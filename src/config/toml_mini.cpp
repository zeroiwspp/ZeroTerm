#include "config/toml_mini.hpp"

#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstdlib>

namespace zt::toml {

namespace {

class Parser {
public:
    explicit Parser(std::string_view src) : src_(src) {}

    ParseResult run() {
        ParseResult res;
        Table* current = &res.root;

        // Skip optional UTF-8 BOM
        if (src_.size() >= 3 &&
            static_cast<uint8_t>(src_[0]) == 0xEF &&
            static_cast<uint8_t>(src_[1]) == 0xBB &&
            static_cast<uint8_t>(src_[2]) == 0xBF) {
            pos_ = 3;
        }

        while (pos_ < src_.size()) {
            skip_ws_and_comments(true);
            if (pos_ >= src_.size()) break;

            if (peek() == '[') {
                if (peek(1) == '[') {
                    // [[array_of_tables]]
                    pos_ += 2;
                    std::vector<std::string> path;
                    if (!parse_key_path(path)) return fail(res, "Invalid array-of-tables header");
                    skip_ws_inline();
                    if (peek() != ']' || peek(1) != ']') {
                        return fail(res, "Expected ']]' to close array-of-tables header");
                    }
                    pos_ += 2;
                    if (!expect_eol_or_eof()) return fail(res, "Unexpected trailing tokens after header");
                    current = ensure_array_table(res.root, path);
                    if (!current) return fail(res, "Conflicting table/array type for header");
                } else {
                    // [table]
                    ++pos_;
                    std::vector<std::string> path;
                    if (!parse_key_path(path)) return fail(res, "Invalid table header");
                    skip_ws_inline();
                    if (peek() != ']') return fail(res, "Expected ']' to close table header");
                    ++pos_;
                    if (!expect_eol_or_eof()) return fail(res, "Unexpected trailing tokens after header");
                    current = ensure_table(res.root, path);
                    if (!current) return fail(res, "Conflicting table type for header");
                }
                continue;
            }

            // Key = Value
            std::vector<std::string> key_path;
            if (!parse_key_path(key_path) || key_path.empty()) {
                return fail(res, "Expected key name");
            }
            skip_ws_inline();
            if (peek() != '=') {
                return fail(res, "Expected '=' after key");
            }
            ++pos_;
            skip_ws_inline();

            Value val;
            if (!parse_value(val)) {
                return fail(res, err_.empty() ? "Invalid value" : err_);
            }
            if (!expect_eol_or_eof()) {
                return fail(res, "Unexpected trailing characters after value");
            }

            Table* target = current;
            for (size_t i = 0; i + 1 < key_path.size(); ++i) {
                auto& entry = (*target)[key_path[i]];
                if (std::holds_alternative<std::monostate>(entry.data)) {
                    entry.data = Table{};
                }
                if (!entry.is_table()) {
                    return fail(res, "Key conflicts with non-table value");
                }
                target = std::get_if<Table>(&entry.data);
            }
            (*target)[key_path.back()] = std::move(val);
        }

        return res;
    }

private:
    char peek(size_t offset = 0) const noexcept {
        return (pos_ + offset < src_.size()) ? src_[pos_ + offset] : '\0';
    }

    void advance() noexcept {
        if (pos_ < src_.size()) {
            if (src_[pos_] == '\n') ++line_;
            ++pos_;
        }
    }

    void skip_ws_inline() noexcept {
        while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t')) {
            ++pos_;
        }
    }

    void skip_ws_and_comments(bool allow_newlines) noexcept {
        while (pos_ < src_.size()) {
            const char c = src_[pos_];
            if (c == ' ' || c == '\t' || (allow_newlines && (c == '\r' || c == '\n'))) {
                advance();
            } else if (c == '#') {
                while (pos_ < src_.size() && src_[pos_] != '\n') ++pos_;
            } else {
                break;
            }
        }
    }

    bool expect_eol_or_eof() noexcept {
        skip_ws_inline();
        if (pos_ >= src_.size()) return true;
        if (peek() == '#') {
            while (pos_ < src_.size() && src_[pos_] != '\n') ++pos_;
        }
        if (pos_ >= src_.size()) return true;
        if (peek() == '\r') ++pos_;
        if (peek() == '\n') {
            advance();
            return true;
        }
        return false;
    }

    static bool is_bare_key_char(char c) noexcept {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '-';
    }

    bool parse_single_key(std::string& out) {
        skip_ws_inline();
        if (peek() == '"') return parse_basic_string(out);
        if (peek() == '\'') return parse_literal_string(out);
        const size_t start = pos_;
        while (pos_ < src_.size() && is_bare_key_char(src_[pos_])) ++pos_;
        if (pos_ == start) return false;
        out.assign(src_.substr(start, pos_ - start));
        return true;
    }

    bool parse_key_path(std::vector<std::string>& out) {
        out.clear();
        while (true) {
            std::string seg;
            if (!parse_single_key(seg)) return false;
            out.push_back(std::move(seg));
            skip_ws_inline();
            if (peek() == '.') {
                ++pos_;
                continue;
            }
            break;
        }
        return !out.empty();
    }

    bool parse_basic_string(std::string& out) {
        if (peek() != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '"') return true;
            if (c == '\n' || c == '\r') {
                err_ = "Unterminated string literal";
                return false;
            }
            if (c == '\\') {
                if (pos_ >= src_.size()) return false;
                const char esc = src_[pos_++];
                switch (esc) {
                case 'b': out.push_back('\b'); break;
                case 't': out.push_back('\t'); break;
                case 'n': out.push_back('\n'); break;
                case 'f': out.push_back('\f'); break;
                case 'r': out.push_back('\r'); break;
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case 'u':
                case 'U': {
                    const size_t digits = (esc == 'u') ? 4 : 8;
                    if (pos_ + digits > src_.size()) return false;
                    uint32_t cp = 0;
                    for (size_t i = 0; i < digits; ++i) {
                        const char h = src_[pos_++];
                        uint32_t v = 0;
                        if (h >= '0' && h <= '9') v = static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') v = static_cast<uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') v = static_cast<uint32_t>(h - 'A' + 10);
                        else return false;
                        cp = (cp << 4) | v;
                    }
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else if (cp < 0x10000) {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else if (cp <= 0x10FFFF) {
                        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    err_ = "Invalid escape sequence";
                    return false;
                }
            } else {
                out.push_back(c);
            }
        }
        err_ = "Unterminated string literal";
        return false;
    }

    bool parse_literal_string(std::string& out) {
        if (peek() != '\'') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '\'') return true;
            if (c == '\n' || c == '\r') {
                err_ = "Unterminated literal string";
                return false;
            }
            out.push_back(c);
        }
        err_ = "Unterminated literal string";
        return false;
    }

    bool parse_value(Value& out) {
        skip_ws_inline();
        if (pos_ >= src_.size()) return false;

        const char c = peek();
        if (c == '"') {
            std::string s;
            if (!parse_basic_string(s)) return false;
            out = Value(std::move(s));
            return true;
        }
        if (c == '\'') {
            std::string s;
            if (!parse_literal_string(s)) return false;
            out = Value(std::move(s));
            return true;
        }
        if (c == '[') {
            return parse_array(out);
        }
        if (src_.substr(pos_).starts_with("true") && is_token_boundary(pos_ + 4)) {
            pos_ += 4;
            out = Value(true);
            return true;
        }
        if (src_.substr(pos_).starts_with("false") && is_token_boundary(pos_ + 5)) {
            pos_ += 5;
            out = Value(false);
            return true;
        }
        if (c == '+' || c == '-' || (c >= '0' && c <= '9')) {
            return parse_number(out);
        }
        return false;
    }

    bool is_token_boundary(size_t idx) const noexcept {
        if (idx >= src_.size()) return true;
        const char c = src_[idx];
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '#' || c == ',' || c == ']';
    }

    bool parse_number(Value& out) {
        const size_t start = pos_;
        bool is_float = false;
        std::string clean;
        clean.reserve(32);

        if (peek() == '+' || peek() == '-') {
            clean.push_back(src_[pos_++]);
        }
        while (pos_ < src_.size()) {
            const char c = src_[pos_];
            if (c >= '0' && c <= '9') {
                clean.push_back(c);
                ++pos_;
            } else if (c == '_') {
                ++pos_;
            } else if (c == '.' || c == 'e' || c == 'E') {
                is_float = true;
                clean.push_back(c);
                ++pos_;
                if ((c == 'e' || c == 'E') && (peek() == '+' || peek() == '-')) {
                    clean.push_back(src_[pos_++]);
                }
            } else {
                break;
            }
        }
        if (clean.empty() || !is_token_boundary(pos_)) {
            pos_ = start;
            return false;
        }

        if (is_float) {
            char* end_ptr = nullptr;
            const double d = std::strtod(clean.c_str(), &end_ptr);
            if (end_ptr != clean.c_str() + clean.size()) return false;
            out = Value(d);
            return true;
        }

        int64_t v = 0;
        const auto [ptr, ec] = std::from_chars(clean.data(), clean.data() + clean.size(), v);
        if (ec != std::errc{} || ptr != clean.data() + clean.size()) return false;
        out = Value(v);
        return true;
    }

    bool parse_array(Value& out) {
        if (peek() != '[') return false;
        ++pos_;
        Array arr;
        while (true) {
            skip_ws_and_comments(true);
            if (pos_ >= src_.size()) {
                err_ = "Unterminated array";
                return false;
            }
            if (peek() == ']') {
                ++pos_;
                out = Value(std::move(arr));
                return true;
            }
            Value elem;
            if (!parse_value(elem)) return false;
            arr.push_back(std::move(elem));
            skip_ws_and_comments(true);
            if (peek() == ',') {
                ++pos_;
                continue;
            }
            if (peek() == ']') {
                ++pos_;
                out = Value(std::move(arr));
                return true;
            }
            err_ = "Expected ',' or ']' in array";
            return false;
        }
    }

    static Table* ensure_table(Table& root, const std::vector<std::string>& path) {
        Table* cur = &root;
        for (const auto& seg : path) {
            auto& entry = (*cur)[seg];
            if (std::holds_alternative<std::monostate>(entry.data)) {
                entry.data = Table{};
            }
            if (auto* tbl = std::get_if<Table>(&entry.data)) {
                cur = tbl;
            } else if (auto* arr = std::get_if<Array>(&entry.data)) {
                if (arr->empty() || !arr->back().is_table()) return nullptr;
                cur = std::get_if<Table>(&arr->back().data);
            } else {
                return nullptr;
            }
        }
        return cur;
    }

    static Table* ensure_array_table(Table& root, const std::vector<std::string>& path) {
        if (path.empty()) return nullptr;
        Table* cur = &root;
        for (size_t i = 0; i + 1 < path.size(); ++i) {
            auto& entry = (*cur)[path[i]];
            if (std::holds_alternative<std::monostate>(entry.data)) {
                entry.data = Table{};
            }
            if (auto* tbl = std::get_if<Table>(&entry.data)) {
                cur = tbl;
            } else if (auto* arr = std::get_if<Array>(&entry.data)) {
                if (arr->empty() || !arr->back().is_table()) return nullptr;
                cur = std::get_if<Table>(&arr->back().data);
            } else {
                return nullptr;
            }
        }

        auto& leaf = (*cur)[path.back()];
        if (std::holds_alternative<std::monostate>(leaf.data)) {
            leaf.data = Array{};
        }
        auto* arr = std::get_if<Array>(&leaf.data);
        if (!arr) return nullptr;
        arr->emplace_back(Table{});
        return std::get_if<Table>(&arr->back().data);
    }

    ParseResult fail(ParseResult& res, std::string msg) const {
        res.ok = false;
        res.error = std::move(msg);
        res.error_line = line_;
        return res;
    }

    std::string_view src_;
    size_t pos_ = 0;
    size_t line_ = 1;
    std::string err_;
};

} // namespace

ParseResult parse(std::string_view input) {
    Parser p(input);
    return p.run();
}

const Value* find_value(const Table& tbl, std::string_view key) noexcept {
    const auto it = tbl.find(key);
    return it == tbl.end() ? nullptr : &it->second;
}

const Table* find_table(const Table& tbl, std::string_view key) noexcept {
    const Value* v = find_value(tbl, key);
    return v ? v->as_table() : nullptr;
}

const Array* find_array(const Table& tbl, std::string_view key) noexcept {
    const Value* v = find_value(tbl, key);
    return v ? v->as_array() : nullptr;
}

std::optional<std::string_view> find_string(const Table& tbl, std::string_view key) noexcept {
    const Value* v = find_value(tbl, key);
    if (!v) return std::nullopt;
    if (const auto* s = v->as_string()) return std::string_view(*s);
    return std::nullopt;
}

std::optional<int64_t> find_int(const Table& tbl, std::string_view key) noexcept {
    const Value* v = find_value(tbl, key);
    if (!v) return std::nullopt;
    if (const auto* i = v->as_int()) return *i;
    return std::nullopt;
}

std::optional<double> find_number(const Table& tbl, std::string_view key) noexcept {
    const Value* v = find_value(tbl, key);
    return v ? v->as_number() : std::nullopt;
}

std::optional<bool> find_bool(const Table& tbl, std::string_view key) noexcept {
    const Value* v = find_value(tbl, key);
    if (!v) return std::nullopt;
    if (const auto* b = v->as_bool()) return *b;
    return std::nullopt;
}

std::string quote_string(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\b': out += "\\b"; break;
        case '\t': out += "\\t"; break;
        case '\n': out += "\\n"; break;
        case '\f': out += "\\f"; break;
        case '\r': out += "\\r"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

} // namespace zt::toml
