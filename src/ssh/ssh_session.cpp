#include "ssh/ssh_session.hpp"
#include "crypto/openssh_key.hpp"
#include "security/credential_store.hpp"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <filesystem>

namespace zt {

namespace {

std::vector<std::string> default_key_candidates() {
  std::vector<std::string> paths;
  wchar_t home[MAX_PATH]{};
  const DWORD n = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
  if (n > 0 && n < MAX_PATH) {
    const std::filesystem::path ssh_dir = std::filesystem::path(home) / L".ssh";
    for (const wchar_t *name : {L"id_ed25519", L"id_ecdsa", L"id_rsa"}) {
      auto p = ssh_dir / name;
      if (std::filesystem::exists(p)) {
        paths.push_back(wide_to_utf8(p.wstring()));
      }
    }
  }
  return paths;
}

bool method_allowed(std::string_view methods_csv, std::string_view method) {
  size_t pos = 0;
  while (pos < methods_csv.size()) {
    size_t comma = methods_csv.find(',', pos);
    if (comma == std::string_view::npos)
      comma = methods_csv.size();
    if (methods_csv.substr(pos, comma - pos) == method)
      return true;
    pos = comma + 1;
  }
  return false;
}

} // namespace

SshSession::SshSession() = default;

SshSession::~SshSession() { disconnect(); }

void SshSession::set_state(SessionState s, std::string_view msg) {
  state_.store(s, std::memory_order_release);
  if (callbacks_.on_state_changed) {
    callbacks_.on_state_changed(s, msg);
  }
}

void SshSession::connect(const SshProfile &profile, std::string term_type,
                         int cols, int rows, int connect_timeout_sec,
                         std::string known_hosts_file, SshCallbacks callbacks,
                         std::vector<SshProfile> jump_chain) {
  disconnect();

  profile_ = profile;
  callbacks_ = std::move(callbacks);
  rx_ring_.clear();
  {
    std::scoped_lock lk(tx_mutex_);
    tx_queue_.clear();
    resize_pending_ = false;
    pending_cols_ = cols;
    pending_rows_ = rows;
  }
  {
    std::scoped_lock lk(sftp_mutex_);
    sftp_queue_.clear();
  }
  sftp_cancel_.store(false, std::memory_order_release);

  worker_ = std::jthread(
      [this, term = std::move(term_type), cols, rows,
       timeout = connect_timeout_sec, kh = std::move(known_hosts_file),
       hops = std::move(jump_chain)](std::stop_token st) mutable {
        worker_main(st, std::move(term), cols, rows, timeout, std::move(kh),
                    std::move(hops));
      });
}

void SshSession::disconnect() {
  sftp_cancel_.store(true, std::memory_order_release);
  if (worker_.joinable()) {
    worker_.request_stop();
    worker_.join();
  }
}

void SshSession::emit_sftp(SftpEvent ev) {
  if (callbacks_.on_sftp_event) {
    callbacks_.on_sftp_event(std::move(ev));
  }
}

void SshSession::enqueue_sftp(SftpTask task) {
  std::scoped_lock lk(sftp_mutex_);
  sftp_queue_.push_back(std::move(task));
}

void SshSession::sftp_list_dir(std::string remote_path) {
  SftpTask t;
  t.op = SftpTask::Op::ListDir;
  t.path1 = std::move(remote_path);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_set_jump_target(std::string target) {
  sftp_cancel_.store(true, std::memory_order_release);
  SftpTask t;
  t.op = SftpTask::Op::SetJumpTarget;
  t.path1 = std::move(target);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_close() {
  sftp_cancel_.store(true, std::memory_order_release);
  SftpTask t;
  t.op = SftpTask::Op::Close;
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_download(std::string remote_path, std::wstring local_wpath) {
  sftp_cancel_.store(false, std::memory_order_release);
  SftpTask t;
  t.op = SftpTask::Op::Download;
  t.path1 = std::move(remote_path);
  t.local_wpath = std::move(local_wpath);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_download_dir(std::string remote_dir, std::wstring local_dest_dir) {
  sftp_cancel_.store(false, std::memory_order_release);
  SftpTask t;
  t.op = SftpTask::Op::DownloadDir;
  t.path1 = std::move(remote_dir);
  t.local_wpath = std::move(local_dest_dir);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_download_dir_as_tar(
    std::string remote_dir, std::string archive_root_name, std::wstring local_tar_wpath) {
  sftp_cancel_.store(false, std::memory_order_release);
  SftpTask t;
  t.op = SftpTask::Op::DownloadDirTar;
  t.path1 = std::move(remote_dir);
  t.path2 = std::move(archive_root_name);
  t.local_wpath = std::move(local_tar_wpath);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_upload(std::wstring local_wpath, std::string remote_path) {
  sftp_cancel_.store(false, std::memory_order_release);
  SftpTask t;
  t.op = SftpTask::Op::Upload;
  t.local_wpath = std::move(local_wpath);
  t.path1 = std::move(remote_path);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_mkdir(std::string remote_path) {
  SftpTask t;
  t.op = SftpTask::Op::Mkdir;
  t.path1 = std::move(remote_path);
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_delete(std::string remote_path, bool is_dir) {
  SftpTask t;
  t.op = SftpTask::Op::Delete;
  t.path1 = std::move(remote_path);
  t.is_dir = is_dir;
  enqueue_sftp(std::move(t));
}

void SshSession::sftp_rename(std::string old_path, std::string new_path) {
  SftpTask t;
  t.op = SftpTask::Op::Rename;
  t.path1 = std::move(old_path);
  t.path2 = std::move(new_path);
  enqueue_sftp(std::move(t));
}

void SshSession::send(std::string_view bytes) {
  if (bytes.empty())
    return;
  std::scoped_lock lk(tx_mutex_);
  const auto *ptr = reinterpret_cast<const uint8_t *>(bytes.data());
  tx_queue_.insert(tx_queue_.end(), ptr, ptr + bytes.size());
}

void SshSession::resize(int cols, int rows) {
  std::scoped_lock lk(tx_mutex_);
  pending_cols_ = std::max(1, cols);
  pending_rows_ = std::max(1, rows);
  resize_pending_ = true;
}

void SshSession::push_rx_blocking(std::span<const uint8_t> data,
                                  std::stop_token st) {
  size_t offset = 0;
  while (offset < data.size() && !st.stop_requested()) {
    const size_t written = rx_ring_.write(data.subspan(offset));
    offset += written;
    if (written > 0 && callbacks_.on_data_ready) {
      callbacks_.on_data_ready();
    }
    if (offset < data.size()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
}

bool SshSession::authenticate(ssh::SshTransport &transport,
                              const SshProfile &prof, std::stop_token st,
                              std::string &err_out) {
  if (!transport.request_userauth(st, err_out)) {
    return false;
  }

  std::string username = prof.username;
  if (username.empty()) {
    wchar_t user_buf[256]{};
    DWORD len = 256;
    if (GetUserNameW(user_buf, &len) && len > 1) {
      username = wide_to_utf8(std::wstring_view(user_buf, len - 1));
    }
  }

  // 1. Probe allowed auth methods via "none"
  std::string allowed;
  if (transport.auth_none(username, allowed, st, err_out)) {
    return true;
  }
  if (!err_out.empty())
    return false;

  const bool allow_pk = method_allowed(allowed, "publickey");
  const bool allow_pw = method_allowed(allowed, "password");
  const bool allow_ki = method_allowed(allowed, "keyboard-interactive");

  auto try_key_files = [&](const std::vector<std::string> &candidates,
                           std::string &last_key_err) -> bool {
    for (const auto &key_file : candidates) {
      auto loaded = crypto::load_ssh_private_key_file(key_file);

      if (loaded.status == crypto::KeyLoadStatus::NeedPassphrase) {
        if (!prof.id.empty()) {
          if (auto saved = CredentialStore::load_secret(
                  prof.id, SecretKind::KeyPassphrase)) {
            loaded = crypto::load_ssh_private_key_file(key_file, saved->view());
          }
        }
      }
      if ((loaded.status == crypto::KeyLoadStatus::NeedPassphrase ||
           loaded.status == crypto::KeyLoadStatus::WrongPassphrase) &&
          callbacks_.on_secret_prompt) {
        bool remember = false;
        auto prompted = callbacks_.on_secret_prompt(
            "SSH Key Passphrase", "Enter passphrase for key:\n" + key_file,
            !prof.id.empty(), remember);
        if (prompted.has_value()) {
          loaded =
              crypto::load_ssh_private_key_file(key_file, prompted->view());
          if (loaded.status == crypto::KeyLoadStatus::Ok && remember &&
              !prof.id.empty()) {
            (void)CredentialStore::save_secret(
                prof.id, SecretKind::KeyPassphrase, username, *prompted);
          }
        }
      }

      if (loaded.status == crypto::KeyLoadStatus::Ok &&
          loaded.key.has_value()) {
        err_out.clear();
        if (transport.auth_publickey(username, *loaded.key, st, err_out)) {
          return true;
        }
        if (!err_out.empty())
          return false;
        last_key_err = "Server rejected public key: " + key_file;
      } else if (!loaded.error.empty()) {
        last_key_err = loaded.error;
      }
    }
    return false;
  };

  // 2. If user explicitly configured a key file path in Auto/PublicKey mode,
  // try it FIRST!
  std::string last_key_err;
  if ((prof.auth_method == AuthMethod::PublicKey ||
       (prof.auth_method == AuthMethod::Auto && !prof.key_path.empty())) &&
      allow_pk) {
    std::vector<std::string> candidates;
    if (!prof.key_path.empty()) {
      candidates.push_back(prof.key_path);
    } else {
      candidates = default_key_candidates();
    }
    if (try_key_files(candidates, last_key_err))
      return true;
    if (!err_out.empty())
      return false;

    if (prof.auth_method == AuthMethod::PublicKey) {
      err_out = last_key_err.empty()
                    ? "Public key authentication failed (no valid key found)."
                    : last_key_err;
      return false;
    }
  }

  // 3. Try native Windows OpenSSH Agent (\\.\pipe\openssh-ssh-agent) & PuTTY Pageant
  if ((prof.auth_method == AuthMethod::Auto ||
       prof.auth_method == AuthMethod::Agent) &&
      allow_pk) {
    crypto::WindowsSshAgent agent;
    const bool connected = agent.connect();
    size_t tried_keys = 0;
    if (connected) {
      const auto ids = agent.list_identities();
      tried_keys = ids.size();
      for (const auto &id : ids) {
        err_out.clear();
        if (transport.auth_publickey_agent(username, agent, id, st, err_out)) {
          return true;
        }
        if (!err_out.empty())
          return false;
      }
    }
    if (prof.auth_method == AuthMethod::Agent) {
      if (!connected) {
        err_out = "No SSH agent detected (start Windows ssh-agent or PuTTY Pageant).";
      } else if (tried_keys == 0) {
        err_out = "SSH agent is running, but no keys are loaded in ssh-agent / Pageant.";
      } else {
        err_out = "SSH agent authentication failed (tried " + std::to_string(tried_keys) +
                  " key(s); none accepted by server).";
      }
      return false;
    }
  }

  // 4. In Auto mode without an explicit key_path, try default ~/.ssh keys
  // (Ed25519 / ECDSA / RSA)
  if (prof.auth_method == AuthMethod::Auto && prof.key_path.empty() &&
      allow_pk) {
    if (try_key_files(default_key_candidates(), last_key_err))
      return true;
    if (!err_out.empty())
      return false;
  }

  // 5. Password / Keyboard-Interactive
  auto try_password = [&](const SecureString &pw) -> bool {
    if (allow_pw) {
      err_out.clear();
      if (transport.auth_password(username, pw, st, err_out))
        return true;
      if (!err_out.empty())
        return false;
    }
    if (allow_ki) {
      err_out.clear();
      auto responder = [&](std::string_view, std::string_view,
                           const std::vector<ssh::KbdIntPrompt> &prompts)
          -> std::optional<std::vector<SecureString>> {
        std::vector<SecureString> answers;
        answers.reserve(prompts.size());
        for (const auto &p : prompts) {
          if (!p.echo) {
            answers.push_back(pw.clone());
          } else if (callbacks_.on_secret_prompt) {
            bool dummy = false;
            auto ans = callbacks_.on_secret_prompt("SSH Verification", p.prompt,
                                                   false, dummy);
            if (!ans.has_value())
              return std::nullopt;
            answers.push_back(std::move(*ans));
          } else {
            return std::nullopt;
          }
        }
        return answers;
      };
      if (transport.auth_keyboard_interactive(username, responder, st, err_out))
        return true;
    }
    return false;
  };

  if (allow_pw || allow_ki) {
    if (!prof.id.empty()) {
      if (auto saved_pw =
              CredentialStore::load_secret(prof.id, SecretKind::Password)) {
        if (try_password(*saved_pw))
          return true;
        if (!err_out.empty())
          return false;
      }
    }

    for (int attempt = 0; attempt < 3 && !st.stop_requested(); ++attempt) {
      if (!callbacks_.on_secret_prompt)
        break;
      bool remember = false;
      std::string msg = "Password for " + username + "@" + prof.host;
      if (attempt > 0)
        msg += " (authentication failed, try again)";
      auto pw = callbacks_.on_secret_prompt("SSH Authentication", msg,
                                            !prof.id.empty(), remember);
      if (!pw.has_value()) {
        err_out = "Authentication cancelled by user.";
        return false;
      }
      if (try_password(*pw)) {
        if (remember && !prof.id.empty()) {
          (void)CredentialStore::save_secret(prof.id, SecretKind::Password,
                                             username, *pw);
        }
        return true;
      }
      if (!err_out.empty())
        return false;
    }
  }

  if (err_out.empty()) {
    err_out =
        "All authentication methods failed (server allows: " + allowed + ").";
  }
  return false;
}

bool SshSession::connect_verify_and_auth(
    ssh::SshTransport &transport, ssh::SshTransport *via_jump,
    const SshProfile &prof, int connect_timeout_sec,
    const std::string &known_hosts_file, std::string_view role_prefix,
    std::stop_token st, std::string &err_out) {
  const std::string prefix(role_prefix);
  set_state(SessionState::Connecting,
            prefix + "Connecting to " + prof.host + "...");

  const bool handshook =
      via_jump ? transport.connect_and_handshake_via_jump(
                     *via_jump, prof.host, prof.port, connect_timeout_sec, st,
                     err_out)
               : transport.connect_and_handshake(
                     prof.host, prof.port, connect_timeout_sec, st, err_out);
  if (!handshook) {
    return false;
  }

  if (st.stop_requested()) {
    err_out = "Cancelled";
    return false;
  }

  bool prompted_host_key = false;
  std::vector<uint8_t> verified_host_key_blob = transport.server_host_key_blob();
  if (prof.strict_host_key) {
    const std::filesystem::path kh_path = utf8_to_wide(known_hosts_file);
    const HostKeyInfo hk = KnownHosts::inspect_server_key(
        kh_path, prof.host, prof.port, transport.server_host_key_type(),
        transport.server_host_key_blob());

    if (hk.status == HostKeyStatus::Error) {
      err_out = "Host key check error: " + hk.error_message;
      return false;
    }
    if (hk.status != HostKeyStatus::Known) {
      prompted_host_key = true;
      bool trusted = false;
      if (callbacks_.on_verify_host_key) {
        trusted = callbacks_.on_verify_host_key(hk);
      }
      if (!trusted) {
        err_out = hk.status == HostKeyStatus::Changed
                      ? "Connection aborted: host key mismatch (possible MITM)."
                      : "Connection aborted: untrusted host key.";
        return false;
      }
      if (hk.status == HostKeyStatus::Unknown ||
          hk.status == HostKeyStatus::FoundOther) {
        std::string save_err;
        (void)KnownHosts::trust_and_save(kh_path, prof.host, prof.port,
                                         transport.server_host_key_type(),
                                         transport.server_host_key_blob(),
                                         save_err);
      }
    }
  }

  set_state(SessionState::Authenticating,
            prefix + "Authenticating " + prof.host + "...");
  bool authed = authenticate(transport, prof, st, err_out);

  if (!authed && prompted_host_key && !st.stop_requested()) {
    const bool transport_dropped =
        err_out.find("closed connection") != std::string::npos ||
        err_out.find("closed tunneled") != std::string::npos ||
        err_out.find("Server disconnected") != std::string::npos ||
        err_out.find("Timed out") != std::string::npos ||
        err_out.find("Socket ") != std::string::npos;
    if (transport_dropped) {
      set_state(SessionState::Connecting,
                prefix + "Reconnecting after host key approval...");
      err_out.clear();
      const bool rehandshook =
          via_jump ? transport.connect_and_handshake_via_jump(
                         *via_jump, prof.host, prof.port, connect_timeout_sec,
                         st, err_out)
                   : transport.connect_and_handshake(
                         prof.host, prof.port, connect_timeout_sec, st, err_out);
      if (rehandshook) {
        if (!crypto::constant_time_equal(transport.server_host_key_blob(),
                                         verified_host_key_blob)) {
          err_out = "Connection aborted: host key changed on reconnect (possible MITM).";
          return false;
        }
        set_state(SessionState::Authenticating,
                  prefix + "Authenticating " + prof.host + "...");
        authed = authenticate(transport, prof, st, err_out);
      }
    }
  }
  return authed;
}

void SshSession::worker_main(std::stop_token st, std::string term_type,
                             int init_cols, int init_rows,
                             int connect_timeout_sec,
                             std::string known_hosts_file,
                             std::vector<SshProfile> jump_chain) {
  // Declared before transports so forward_agent outlives all callbacks, and hop_transports
  // outlives the final target transport (closing tunnels cleanly inner-to-outer).
  crypto::WindowsSshAgent forward_agent;
  std::vector<std::unique_ptr<ssh::SshTransport>> hop_transports;
  ssh::SshTransport transport;
  std::string err;

  ssh::SshTransport *prev_hop = nullptr;
  for (size_t i = 0; i < jump_chain.size(); ++i) {
    auto hop_tr = std::make_unique<ssh::SshTransport>();
    const std::string role =
        "[Jump " + std::to_string(i + 1) + "/" + std::to_string(jump_chain.size()) + "] ";
    if (!connect_verify_and_auth(*hop_tr, prev_hop, jump_chain[i],
                                 connect_timeout_sec, known_hosts_file, role,
                                 st, err)) {
      hop_tr->close();
      set_state(st.stop_requested() ? SessionState::Disconnected
                                    : SessionState::Error,
                role + err);
      return;
    }
    prev_hop = hop_tr.get();
    hop_transports.push_back(std::move(hop_tr));
  }

  const std::string target_role =
      jump_chain.empty() ? std::string{} : std::string("[Target] ");
  if (!connect_verify_and_auth(transport, prev_hop, profile_,
                               connect_timeout_sec, known_hosts_file,
                               target_role, st, err)) {
    transport.close();
    set_state(st.stop_requested() ? SessionState::Disconnected
                                  : SessionState::Error,
              err);
    return;
  }

  // Always wire the read-only local agent handler so both opt-in shell agent forwarding
  // AND explicit live SFTP jump hops can authenticate seamlessly with Pageant / ssh-agent.
  // (transport.agent_forwarding_enabled_ remains FALSE unless profile_.forward_agent is true
  // or the user explicitly initiates a jumped SFTP hop!)
  if (profile_.forward_agent) {
    (void)forward_agent.connect();
  }
  transport.set_agent_forward_handler(
      [&forward_agent](std::span<const uint8_t> req, std::vector<uint8_t> &resp) {
        forward_agent.forward_request(req, resp);
      });

  if (!transport.open_shell(term_type, init_cols, init_rows, st, err,
                            profile_.forward_agent)) {
    transport.close();
    set_state(SessionState::Error, "Failed to open remote shell: " + err);
    return;
  }

  set_state(SessionState::Connected, "Connected");

  std::vector<uint8_t> local_tx;
  local_tx.reserve(4096);
  auto last_keepalive = std::chrono::steady_clock::now();

  ssh::SftpClient sftp;
  sftp.set_direct_identity(profile_.host, profile_.username);
  std::string current_sftp_dir;

  auto on_rx = [&](std::span<const uint8_t> bytes) {
    push_rx_blocking(bytes, st);
  };
  auto on_sftp_rx = [&](std::span<const uint8_t> bytes) {
    sftp.feed_rx(bytes);
  };

  auto refresh_dir = [&](std::string_view target_dir) -> bool {
    std::string sftp_err;
    std::string resolved;
    if (!sftp.realpath(transport, on_rx, target_dir.empty() ? "." : target_dir, resolved, st, sftp_err)) {
      SftpEvent ev;
      ev.kind = SftpEvent::Kind::Error;
      ev.message = sftp_err;
      emit_sftp(std::move(ev));
      return false;
    }
    std::vector<ssh::SftpEntry> entries;
    if (!sftp.list_dir(transport, on_rx, resolved, entries, st, sftp_err)) {
      SftpEvent ev;
      ev.kind = SftpEvent::Kind::Error;
      ev.message = sftp_err;
      emit_sftp(std::move(ev));
      return false;
    }
    current_sftp_dir = resolved;
    SftpEvent ev;
    ev.kind = SftpEvent::Kind::DirListing;
    ev.path = resolved;
    ev.jump_target = sftp.jump_target();
    ev.entries = std::move(entries);
    emit_sftp(std::move(ev));
    return true;
  };

  while (!st.stop_requested() && transport.is_connected()) {
    bool do_resize = false;
    int r_cols = 0, r_rows = 0;
    {
      std::scoped_lock lk(tx_mutex_);
      if (resize_pending_) {
        do_resize = true;
        r_cols = pending_cols_;
        r_rows = pending_rows_;
        resize_pending_ = false;
      }
      if (!tx_queue_.empty()) {
        local_tx.swap(tx_queue_);
      }
    }

    if (do_resize) {
      if (!transport.send_window_change(r_cols, r_rows, st, err))
        break;
    }

    if (!local_tx.empty()) {
      if (!transport.send_channel_data(local_tx, st, err))
        break;
      local_tx.clear();
    }

    // Service one queued SFTP task if present (shell RX continues live during every SFTP op!)
    std::optional<SftpTask> sftp_task;
    {
      std::scoped_lock lk(sftp_mutex_);
      if (!sftp_queue_.empty()) {
        sftp_task = std::move(sftp_queue_.front());
        sftp_queue_.pop_front();
      }
    }
    if (sftp_task.has_value()) {
      std::string sftp_err;
      switch (sftp_task->op) {
      case SftpTask::Op::ListDir:
        refresh_dir(sftp_task->path1);
        break;
      case SftpTask::Op::SetJumpTarget: {
        sftp_cancel_.store(false, std::memory_order_release);
        sftp.set_jump_target(transport, sftp_task->path1);
        if (sftp_task->path1.empty() && !profile_.forward_agent) {
          transport.set_agent_forwarding_enabled(false);
        }
        current_sftp_dir.clear();
        if (refresh_dir(".")) {
          SftpEvent st_ev;
          st_ev.kind = SftpEvent::Kind::Status;
          if (sftp.jump_target().empty()) {
            st_ev.message = "Returned to direct host";
          } else if (sftp.used_sudo()) {
            st_ev.message = "Switched to " + sftp.jump_target() + " (via sudo)";
          } else {
            st_ev.message = "Hopped to " + sftp.jump_target();
          }
          emit_sftp(std::move(st_ev));
        }
        break;
      }
      case SftpTask::Op::Close:
        // Close the remote SFTP channel while hidden, but preserve jump_target_ so
        // reopening the SFTP drawer stays on the exact same jumped host / sudo user!
        sftp.close(transport);
        if (!profile_.forward_agent) {
          transport.set_agent_forwarding_enabled(false);
        }
        current_sftp_dir.clear();
        {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Closed;
          emit_sftp(std::move(ev));
        }
        break;
      case SftpTask::Op::Mkdir:
        if (sftp.mkdir(transport, on_rx, sftp_task->path1, st, sftp_err)) {
          SftpEvent st_ev;
          st_ev.kind = SftpEvent::Kind::Status;
          st_ev.message = "Created folder";
          emit_sftp(std::move(st_ev));
          refresh_dir(current_sftp_dir);
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      case SftpTask::Op::Delete: {
        const bool ok = sftp_task->is_dir
                            ? sftp.rmdir(transport, on_rx, sftp_task->path1, st, sftp_err)
                            : sftp.remove_file(transport, on_rx, sftp_task->path1, st, sftp_err);
        if (ok) {
          SftpEvent st_ev;
          st_ev.kind = SftpEvent::Kind::Status;
          st_ev.message = "Deleted successfully";
          emit_sftp(std::move(st_ev));
          refresh_dir(current_sftp_dir);
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      }
      case SftpTask::Op::Rename:
        if (sftp.rename(transport, on_rx, sftp_task->path1, sftp_task->path2, st, sftp_err)) {
          SftpEvent st_ev;
          st_ev.kind = SftpEvent::Kind::Status;
          st_ev.message = "Renamed successfully";
          emit_sftp(std::move(st_ev));
          refresh_dir(current_sftp_dir);
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      case SftpTask::Op::Download: {
        sftp_cancel_.store(false, std::memory_order_release);
        auto last_emit = std::chrono::steady_clock::now() - std::chrono::seconds(1);
        const std::string fname = [&]() {
          const size_t sl = sftp_task->path1.rfind('/');
          return sl == std::string::npos ? sftp_task->path1 : sftp_task->path1.substr(sl + 1);
        }();
        auto prog = [&](uint64_t done, uint64_t total) {
          const auto now = std::chrono::steady_clock::now();
          if (done < total && std::chrono::duration_cast<std::chrono::milliseconds>(now - last_emit).count() < 40) {
            return;
          }
          last_emit = now;
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferProgress;
          ev.path = fname;
          ev.bytes_done = done;
          ev.bytes_total = total;
          ev.is_upload = false;
          emit_sftp(std::move(ev));
        };
        if (sftp.download_file(transport, on_rx, sftp_task->path1, sftp_task->local_wpath, prog, sftp_cancel_, st, sftp_err)) {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferDone;
          ev.path = fname;
          ev.message = "Downloaded " + fname;
          ev.is_upload = false;
          emit_sftp(std::move(ev));
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      }
      case SftpTask::Op::DownloadDir: {
        sftp_cancel_.store(false, std::memory_order_release);
        auto last_emit = std::chrono::steady_clock::now() - std::chrono::seconds(1);
        const std::string dname = [&]() {
          const size_t sl = sftp_task->path1.rfind('/');
          return sl == std::string::npos ? sftp_task->path1 : sftp_task->path1.substr(sl + 1);
        }();
        auto prog = [&](uint64_t done, uint64_t total) {
          const auto now = std::chrono::steady_clock::now();
          if (done < total && std::chrono::duration_cast<std::chrono::milliseconds>(now - last_emit).count() < 40) {
            return;
          }
          last_emit = now;
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferProgress;
          ev.path = dname + "/";
          ev.bytes_done = done;
          ev.bytes_total = total;
          ev.is_upload = false;
          emit_sftp(std::move(ev));
        };
        size_t file_count = 0;
        if (sftp.download_dir(transport, on_rx, sftp_task->path1, sftp_task->local_wpath, prog, sftp_cancel_, st, sftp_err, &file_count)) {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferDone;
          ev.path = dname;
          ev.message = "Downloaded " + dname + "/ (" + std::to_string(file_count) +
                       (file_count == 1 ? " file)" : " files)");
          ev.is_upload = false;
          emit_sftp(std::move(ev));
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      }
      case SftpTask::Op::DownloadDirTar: {
        sftp_cancel_.store(false, std::memory_order_release);
        auto last_emit = std::chrono::steady_clock::now() - std::chrono::seconds(1);
        const std::string tname = sftp_task->path2.empty() ? "archive.tar" : (sftp_task->path2 + ".tar");
        auto prog = [&](uint64_t done, uint64_t total) {
          const auto now = std::chrono::steady_clock::now();
          if (done < total && std::chrono::duration_cast<std::chrono::milliseconds>(now - last_emit).count() < 40) {
            return;
          }
          last_emit = now;
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferProgress;
          ev.path = tname;
          ev.bytes_done = done;
          ev.bytes_total = total;
          ev.is_upload = false;
          emit_sftp(std::move(ev));
        };
        size_t file_count = 0;
        if (sftp.download_dir_as_tar(transport, on_rx, sftp_task->path1, sftp_task->path2, sftp_task->local_wpath, prog, sftp_cancel_, st, sftp_err, &file_count)) {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferDone;
          ev.path = tname;
          ev.message = "Saved " + tname + " (" + std::to_string(file_count) +
                       (file_count == 1 ? " file)" : " files)");
          ev.is_upload = false;
          emit_sftp(std::move(ev));
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      }
      case SftpTask::Op::Upload: {
        sftp_cancel_.store(false, std::memory_order_release);
        auto last_emit = std::chrono::steady_clock::now() - std::chrono::seconds(1);
        const std::string fname = [&]() {
          const size_t sl = sftp_task->path1.rfind('/');
          return sl == std::string::npos ? sftp_task->path1 : sftp_task->path1.substr(sl + 1);
        }();
        auto prog = [&](uint64_t done, uint64_t total) {
          const auto now = std::chrono::steady_clock::now();
          if (done < total && std::chrono::duration_cast<std::chrono::milliseconds>(now - last_emit).count() < 40) {
            return;
          }
          last_emit = now;
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferProgress;
          ev.path = fname;
          ev.bytes_done = done;
          ev.bytes_total = total;
          ev.is_upload = true;
          emit_sftp(std::move(ev));
        };
        if (sftp.upload_file(transport, on_rx, sftp_task->local_wpath, sftp_task->path1, prog, sftp_cancel_, st, sftp_err)) {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::TransferDone;
          ev.path = fname;
          ev.message = "Uploaded " + fname;
          ev.is_upload = true;
          emit_sftp(std::move(ev));
          refresh_dir(current_sftp_dir);
        } else {
          SftpEvent ev;
          ev.kind = SftpEvent::Kind::Error;
          ev.message = sftp_err;
          emit_sftp(std::move(ev));
        }
        break;
      }
      }
      if (!transport.is_connected() || transport.channel_closed()) break;
    }

    if (!transport.poll_channel(10, on_rx, st, err, on_sftp_rx)) {
      break;
    }

    if (profile_.keepalive_sec > 0) {
      const auto now = std::chrono::steady_clock::now();
      if (std::chrono::duration_cast<std::chrono::seconds>(now - last_keepalive)
              .count() >= profile_.keepalive_sec) {
        last_keepalive = now;
        if (!transport.send_keepalive(st, err))
          break;
      }
    }
  }

  transport.send_disconnect_graceful();
  transport.close();
  for (auto it = hop_transports.rbegin(); it != hop_transports.rend(); ++it) {
    (*it)->send_disconnect_graceful();
    (*it)->close();
  }

  if (st.stop_requested()) {
    set_state(SessionState::Disconnected, "Closed");
  } else if (!err.empty()) {
    set_state(SessionState::Disconnected, err);
  } else {
    set_state(SessionState::Disconnected, "Remote host closed connection");
  }
}

} // namespace zt
