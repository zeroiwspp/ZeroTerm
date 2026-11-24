#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace zt::toml {

struct Value;
using Table = std::map<std::string, Value, std::less<>>;
using Array = std::vector<Value>;

struct Value {
    using Storage = std::variant<std::monostate, std::string, int64_t, double, bool, Array, Table>;
    Storage data;

    Value() = default;
    Value(std::string s) : data(std::move(s)) {}
    Value(const char* s) : data(std::string(s)) {}
    Value(int64_t v) : data(v) {}
    Value(double v) : data(v) {}
    Value(bool v) : data(v) {}
    Value(Array a) : data(std::move(a)) {}
    Value(Table t) : data(std::move(t)) {}

    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
    [[nodiscard]] bool is_int() const noexcept { return std::holds_alternative<int64_t>(data); }
    [[nodiscard]] bool is_double() const noexcept { return std::holds_alternative<double>(data); }
    [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }
    [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(data); }
    [[nodiscard]] bool is_table() const noexcept { return std::holds_alternative<Table>(data); }

    [[nodiscard]] const std::string* as_string() const noexcept { return std::get_if<std::string>(&data); }
    [[nodiscard]] const int64_t* as_int() const noexcept { return std::get_if<int64_t>(&data); }
    [[nodiscard]] const double* as_double() const noexcept { return std::get_if<double>(&data); }
    [[nodiscard]] const bool* as_bool() const noexcept { return std::get_if<bool>(&data); }
    [[nodiscard]] const Array* as_array() const noexcept { return std::get_if<Array>(&data); }
    [[nodiscard]] const Table* as_table() const noexcept { return std::get_if<Table>(&data); }

    [[nodiscard]] std::optional<double> as_number() const noexcept {
        if (const auto* d = as_double()) return *d;
        if (const auto* i = as_int()) return static_cast<double>(*i);
        return std::nullopt;
    }
};

struct ParseResult {
    Table root;
    bool ok = true;
    std::string error;
    size_t error_line = 0;
};

// Zero-dependency TOML v1.0 subset parser supporting:
//   - Comments (#)
//   - [section] and [a.b] tables
//   - [[array_of_tables]]
//   - Basic ("...") & literal ('...') strings with escape sequences
//   - Signed integers, floats, booleans
//   - Single-line and multi-line arrays [...]
[[nodiscard]] ParseResult parse(std::string_view input);

// Safe lookup helpers
[[nodiscard]] const Value* find_value(const Table& tbl, std::string_view key) noexcept;
[[nodiscard]] const Table* find_table(const Table& tbl, std::string_view key) noexcept;
[[nodiscard]] const Array* find_array(const Table& tbl, std::string_view key) noexcept;
[[nodiscard]] std::optional<std::string_view> find_string(const Table& tbl, std::string_view key) noexcept;
[[nodiscard]] std::optional<int64_t> find_int(const Table& tbl, std::string_view key) noexcept;
[[nodiscard]] std::optional<double> find_number(const Table& tbl, std::string_view key) noexcept;
[[nodiscard]] std::optional<bool> find_bool(const Table& tbl, std::string_view key) noexcept;

// Escape a string into a TOML basic string literal ("...")
[[nodiscard]] std::string quote_string(std::string_view s);

} // namespace zt::toml
