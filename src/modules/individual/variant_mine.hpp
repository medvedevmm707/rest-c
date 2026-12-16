#pragma once
// ВАРИАНТ 16. Генератор криптографически стойких последовательностей.
//
// Входные параметры (JSON):
//   password_length (int)  — длина пароля, целое число [4; 64]
//   uppercase       (bool) — заглавные буквы A-Z
//   lowercase       (bool) — строчные буквы a-z
//   digits          (bool) — цифры 0-9
//   special_chars   (bool) — спецсимволы !@#$%^&*()-_=+[]{}|;:,.<>?
//
// Выходные параметры (JSON):
//   password      (string) — сгенерированный пароль
//   actual_length (int)    — фактическая длина пароля
//   complexity    (string) — оценка сложности: "низкая" / "средняя" / "высокая"
//
// Зависимости: только стандартная библиотека C++17.

#include <string>
#include <vector>
#include <random>
#include <cmath>
#include <cstdlib>
#include <cctype>
#include "../../json.hpp"

namespace TaskVariant {

    inline constexpr int MIN_PASSWORD_LENGTH = 4;
    inline constexpr int MAX_PASSWORD_LENGTH = 64;

    inline const std::string CHARS_UPPER   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    inline const std::string CHARS_LOWER   = "abcdefghijklmnopqrstuvwxyz";
    inline const std::string CHARS_DIGITS  = "0123456789";
    inline const std::string CHARS_SPECIAL = "!@#$%^&*()-_=+[]{}|;:,.<>?";

    struct Input {
        int         password_length = 0;
        bool        uppercase       = false;
        bool        lowercase       = false;
        bool        digits          = false;
        bool        special_chars   = false;
        std::string parse_error;
    };

    struct Output {
        std::string password;
        int         actual_length = 0;
        std::string complexity;
    };

    // Оценка сложности пароля на основе информационной энтропии E = L * log2(N)
    // и количества используемых наборов символов.
    inline std::string evaluate_complexity(int length, size_t alphabet_size, int categories_count) {
        if (length < 8 || alphabet_size == 0) {
            return "низкая";
        }
        double entropy = static_cast<double>(length) * std::log2(static_cast<double>(alphabet_size));
        if (entropy >= 70.0 && categories_count >= 3 && length >= 12) {
            return "высокая";
        }
        if (entropy >= 45.0 && categories_count >= 2) {
            return "средняя";
        }
        return "низкая";
    }

    // Генерация криптографически стойкой последовательности символов.
    inline Output calculate(const Input& in) {
        Output out{};
        std::vector<std::string> pools;
        std::string full_alphabet;

        if (in.uppercase)     { pools.push_back(CHARS_UPPER);   full_alphabet += CHARS_UPPER; }
        if (in.lowercase)     { pools.push_back(CHARS_LOWER);   full_alphabet += CHARS_LOWER; }
        if (in.digits)        { pools.push_back(CHARS_DIGITS);  full_alphabet += CHARS_DIGITS; }
        if (in.special_chars) { pools.push_back(CHARS_SPECIAL); full_alphabet += CHARS_SPECIAL; }

        std::random_device rd;
        std::string result;
        result.reserve(static_cast<size_t>(in.password_length));

        // 1. Гарантируем наличие хотя бы одного символа из каждой выбранной категории
        for (const auto& pool : pools) {
            if (static_cast<int>(result.size()) < in.password_length) {
                std::uniform_int_distribution<size_t> dist(0, pool.size() - 1);
                result.push_back(pool[dist(rd)]);
            }
        }

        // 2. Добираем оставшиеся символы из объединённого алфавита
        std::uniform_int_distribution<size_t> full_dist(0, full_alphabet.size() - 1);
        while (static_cast<int>(result.size()) < in.password_length) {
            result.push_back(full_alphabet[full_dist(rd)]);
        }

        // 3. Криптографическое перемешивание Фишера — Йетса
        if (result.size() > 1) {
            for (size_t i = result.size() - 1; i > 0; --i) {
                std::uniform_int_distribution<size_t> swap_dist(0, i);
                size_t j = swap_dist(rd);
                std::swap(result[i], result[j]);
            }
        }

        out.password      = result;
        out.actual_length = static_cast<int>(result.size());
        out.complexity    = evaluate_complexity(out.actual_length,
                                                full_alphabet.size(),
                                                static_cast<int>(pools.size()));
        return out;
    }

    // Проверка ограничений входных данных.
    inline std::string validate(const Input& in) {
        if (!in.parse_error.empty())
            return in.parse_error;

        if (in.password_length < MIN_PASSWORD_LENGTH || in.password_length > MAX_PASSWORD_LENGTH)
            return "password_length must be in [4, 64]";

        if (!in.uppercase && !in.lowercase && !in.digits && !in.special_chars)
            return "at least one character set must be enabled";

        return "";
    }

    namespace detail {
        enum class Read { Ok, Missing, BadType };

        inline bool locate_value(const std::string& body, const std::string& key, size_t& pos) {
            const std::string quoted = "\"" + key + "\"";
            size_t p = body.find(quoted);
            if (p == std::string::npos) return false;
            p += quoted.size();

            while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
            if (p >= body.size() || body[p] != ':') return false;
            ++p;
            while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
            if (p >= body.size()) return false;

            pos = p;
            return true;
        }

        inline Read read_int(const std::string& body, const std::string& key, int& value) {
            size_t p = 0;
            if (!locate_value(body, key, p)) return Read::Missing;

            char c = body[p];
            if (!(c == '-' || (c >= '0' && c <= '9'))) return Read::BadType;

            const char* begin = body.c_str() + p;
            char* end = nullptr;
            long v = std::strtol(begin, &end, 10);
            if (end == begin) return Read::BadType;

            // Отклоняем дробные числа (например, 12.5) и мусор после числа
            size_t q = p + static_cast<size_t>(end - begin);
            while (q < body.size() && std::isspace(static_cast<unsigned char>(body[q]))) ++q;
            if (q < body.size() && body[q] != ',' && body[q] != '}') return Read::BadType;

            if (v < -1000000L || v > 1000000L) return Read::BadType;
            value = static_cast<int>(v);
            return Read::Ok;
        }

        inline Read read_bool(const std::string& body, const std::string& key, bool& value) {
            size_t p = 0;
            if (!locate_value(body, key, p)) return Read::Missing;

            size_t q = p;
            bool parsed = false;
            if (body.compare(p, 4, "true") == 0) {
                parsed = true;
                q = p + 4;
            } else if (body.compare(p, 5, "false") == 0) {
                parsed = false;
                q = p + 5;
            } else {
                return Read::BadType;
            }

            while (q < body.size() && std::isspace(static_cast<unsigned char>(body[q]))) ++q;
            if (q < body.size() && body[q] != ',' && body[q] != '}') return Read::BadType;

            value = parsed;
            return Read::Ok;
        }
    }

    inline Input parse(const std::string& body) {
        Input in{};

        size_t first = body.find_first_not_of(" \t\r\n");
        size_t last  = body.find_last_not_of(" \t\r\n");
        if (first == std::string::npos || body[first] != '{' || body[last] != '}') {
            in.parse_error = "request body must be a JSON object";
            return in;
        }

        auto r_len = detail::read_int(body, "password_length", in.password_length);
        if (r_len == detail::Read::Missing) { in.parse_error = "missing field: password_length"; return in; }
        if (r_len == detail::Read::BadType) { in.parse_error = "password_length must be an integer"; return in; }

        auto take_bool = [&](const std::string& key, bool& dst) {
            if (!in.parse_error.empty()) return;
            auto r = detail::read_bool(body, key, dst);
            if (r == detail::Read::Missing) in.parse_error = "missing field: " + key;
            if (r == detail::Read::BadType) in.parse_error = key + " must be a boolean";
        };

        take_bool("uppercase",     in.uppercase);
        take_bool("lowercase",     in.lowercase);
        take_bool("digits",        in.digits);
        take_bool("special_chars", in.special_chars);
        return in;
    }

    inline std::string to_json(const Output& out) {
        JObj o;
        o.str("password",      out.password);
        o.int_("actual_length", out.actual_length);
        o.str("complexity",    out.complexity);
        return o.str();
    }

} // namespace TaskVariant
