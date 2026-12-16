#pragma once
// ============================================================================
// МОДУЛЬ INDIVIDUAL: каркас роута.
// Не содержит математики — только вызовы функций варианта.
//
// Эндпоинты модуля:
//   POST /api/v1.1/works/calc-individual         — расчёт (токен обязателен)
//   GET  /api/v1.1/works/history-individual      — история расчётов варианта
//   GET  /api/v1.1/admin/run-tests-individual    — 20 автотестов (admin/owner)
// ============================================================================

#include <string>
#include <vector>
#include <algorithm>
#include <cctype>
#include "../../lib/httplib.h"
#include "../../database.hpp"
#include "../../json.hpp"
#include "../../routes/auth.hpp"

// ПОДКЛЮЧЁН ИНДИВИДУАЛЬНЫЙ ВАРИАНТ 16
#include "variant_mine.hpp"

namespace Individual {
    using namespace std;
    using namespace httplib;

    inline const char* VARIANT_MARK = "%\"password_length\"%";

    struct TestCase { string group, name; bool ok; };

    inline vector<TestCase> run_variant_tests() {
        using namespace TaskVariant;
        auto ok   = [](const string& b) { return validate(parse(b)).empty(); };
        auto bad  = [](const string& b) { return !validate(parse(b)).empty(); };
        auto body = [](const string& len, const string& up, const string& lo,
                       const string& dig, const string& spec) {
            return "{\"password_length\":" + len + ",\"uppercase\":" + up +
                   ",\"lowercase\":" + lo + ",\"digits\":" + dig +
                   ",\"special_chars\":" + spec + "}";
        };

        Output ex1 = calculate(parse(body("12", "true", "true", "true", "false")));
        Output ex2 = calculate(parse(body("8",  "true", "false", "true", "true")));
        Output lo4 = calculate(parse(body("4",  "true", "false", "false", "false")));
        Output hi64 = calculate(parse(body("64", "true", "true", "true", "true")));
        Output only_dig = calculate(parse(body("10", "false", "false", "true", "false")));

        bool has_upper = any_of(ex1.password.begin(), ex1.password.end(), [](unsigned char c) { return std::isupper(c); });
        bool has_lower = any_of(ex1.password.begin(), ex1.password.end(), [](unsigned char c) { return std::islower(c); });
        bool has_digit = any_of(ex1.password.begin(), ex1.password.end(), [](unsigned char c) { return std::isdigit(c); });
        bool no_spec   = none_of(ex1.password.begin(), ex1.password.end(),
                                 [](char c) { return CHARS_SPECIAL.find(c) != string::npos; });
        bool all_digits = all_of(only_dig.password.begin(), only_dig.password.end(), [](unsigned char c) { return std::isdigit(c); });

        Output r1 = calculate(parse(body("16", "true", "true", "true", "true")));
        Output r2 = calculate(parse(body("16", "true", "true", "true", "true")));

        return {
            // ── Корректные данные (5) ──
            {"correct", "Example 1 (len=12, U+L+D): actual_length = 12",
                ex1.actual_length == 12 && (int)ex1.password.size() == 12},
            {"correct", "Example 1 (len=12, U+L+D): complexity is high",
                ex1.complexity == "высокая"},
            {"correct", "Example 1 character pools respected (U, L, D, no special)",
                has_upper && has_lower && has_digit && no_spec},
            {"correct", "Example 2 (len=8, U+D+S): length = 8, complexity is medium",
                ex2.actual_length == 8 && ex2.complexity == "средняя"},
            {"correct", "Cryptographic randomness: consecutive passwords differ",
                r1.password != r2.password},

            // ── Граничные значения (7) ──
            {"boundary", "Minimum length = 4 accepted, complexity low",
                ok(body("4", "true", "false", "false", "false")) && lo4.actual_length == 4 && lo4.complexity == "низкая"},
            {"boundary", "Maximum length = 64 accepted, complexity high",
                ok(body("64", "true", "true", "true", "true")) && hi64.actual_length == 64 && hi64.complexity == "высокая"},
            {"boundary", "Length = 3 (below min) rejected",
                bad(body("3", "true", "true", "true", "true"))},
            {"boundary", "Length = 65 (above max) rejected",
                bad(body("65", "true", "true", "true", "true"))},
            {"boundary", "Single active character set (digits only) accepted",
                ok(body("10", "false", "false", "true", "false")) && all_digits},
            {"boundary", "Length = 7 with 4 sets gives low complexity",
                calculate(parse(body("7", "true", "true", "true", "true"))).complexity == "низкая"},
            {"boundary", "Reversed JSON key order accepted",
                ok("{\"special_chars\":false,\"digits\":true,\"lowercase\":true,\"uppercase\":true,\"password_length\":12}")},

            // ── Неверные данные (5) ──
            {"invalid", "All character sets false rejected",
                bad(body("12", "false", "false", "false", "false"))},
            {"invalid", "Negative password_length rejected",
                bad(body("-5", "true", "true", "false", "false"))},
            {"invalid", "Fractional password_length (12.5) rejected",
                bad(body("12.5", "true", "true", "false", "false"))},
            {"invalid", "String instead of integer for password_length rejected",
                bad(body("\"12\"", "true", "true", "false", "false"))},
            {"invalid", "Integer instead of boolean for uppercase rejected",
                bad(body("12", "1", "true", "false", "false"))},

            // ── Неполные данные (3) ──
            {"incomplete", "Missing password_length field rejected",
                bad("{\"uppercase\":true,\"lowercase\":true,\"digits\":true,\"special_chars\":false}")},
            {"incomplete", "Missing special_chars field rejected",
                bad("{\"password_length\":12,\"uppercase\":true,\"lowercase\":true,\"digits\":true}")},
            {"incomplete", "Empty body and empty JSON object rejected",
                bad("") && bad("{}")},
        };
    }

    inline void init_routes(Server& svr) {

        // ─── POST /works/calc-individual ────────────────────────────────────
        svr.Post("/api/v1.1/works/calc-individual", [](const Request& req, Response& res) {
            string role, name;
            int uid = Auth::auth(req, role, name);
            if (!uid) { res.status = 401; return; }

            auto in = TaskVariant::parse(req.body);

            string err = TaskVariant::validate(in);
            if (!err.empty()) {
                write_log("VALIDATION", "calc-individual by " + name + ": " + err);
                JObj o; o.str("error", err);
                res.status = 400;
                res.set_content(o.str(), "application/json");
                return;
            }

            auto out = TaskVariant::calculate(in);
            string result = TaskVariant::to_json(out);

            db_run("INSERT INTO works (user_id,datetime,input_json,result_json) "
                   "VALUES (?,?,?,?);",
                   {to_string(uid), now_iso(), req.body, result});
            res.set_content(result, "application/json");
        });

        // ─── GET /works/history-individual ──────────────────────────────────
        svr.Get("/api/v1.1/works/history-individual", [](const Request& req, Response& res) {
            string role, name;
            int uid = Auth::auth(req, role, name);
            if (!uid) { res.status = 401; return; }

            int limit = MAX_HISTORY_LIMIT;
            if (req.has_param("limit")) {
                try { limit = max(1, min(stoi(req.get_param_value("limit")), limit)); }
                catch (...) {}
            }

            JArr arr;
            for (auto& r : db_all(
                "SELECT id,datetime,input_json,result_json FROM works "
                "WHERE user_id=? AND input_json LIKE ? "
                "ORDER BY id DESC LIMIT ?;",
                {to_string(uid), VARIANT_MARK, to_string(limit)})) {
                JObj o;
                o.int_("id", stoll(r[0]));
                o.str("datetime", r[1]);
                o.raw("input", r[2]);
                o.raw("result", r[3]);
                arr.add(o.str());
            }
            res.set_content(arr.str(), "application/json");
        });

        // ─── GET /admin/run-tests-individual ────────────────────────────────
        svr.Get("/api/v1.1/admin/run-tests-individual", [](const Request& req, Response& res) {
            string role, name;
            if (!Auth::auth(req, role, name)) { res.status = 401; return; }
            if (!Auth::admin(role))           { res.status = 403; return; }

            auto tests = run_variant_tests();
            int passed = 0;
            JArr cases;
            for (size_t i = 0; i < tests.size(); ++i) {
                if (tests[i].ok) passed++;
                JObj o;
                o.int_("tc_id", (long long)(i + 1));
                o.str("group", tests[i].group);
                o.str("name", tests[i].name);
                o.str("status", tests[i].ok ? "PASSED" : "FAILED");
                cases.add(o.str());
            }
            int total = (int)tests.size();
            JObj rep;
            rep.str("module", "Variant 16: Cryptographically Secure Sequence Generator");
            rep.str("status", passed == total ? "success" : "failed");
            rep.int_("total_tests", total);
            rep.int_("passed", passed);
            rep.int_("failed", total - passed);
            rep.raw("test_cases", cases.str());
            res.set_content(rep.str(), "application/json");
        });
    }
}
