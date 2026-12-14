#pragma once

#include <sodium.h>

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <vector>

class Password {
public:
    static bool hash(const std::string& password, std::string& result) {
        result.clear();
        if (sodium_init() < 0) return false;
        char buf[crypto_pwhash_STRBYTES]{};
        int rc = crypto_pwhash_str(buf, password.c_str(), password.size(),
                                   crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE);
        if (rc == 0) result = buf;
        sodium_memzero(buf, sizeof(buf));
        return rc == 0;
    }

    static bool verify(const std::string& hashStr, const std::string& password) {
        if (sodium_init() < 0 || hashStr.empty()) return false;
        return crypto_pwhash_str_verify(hashStr.c_str(), password.c_str(), password.size()) == 0;
    }

    static bool isValidHash(const std::string& hashStr) {
        return hashStr.size() >= 32 && hashStr.size() < crypto_pwhash_STRBYTES && hashStr[0] == '$';
    }

    static std::string randomHex(size_t bytes) {
        if (sodium_init() < 0 || bytes == 0) return "";
        std::vector<uint8_t> raw(bytes);
        randombytes_buf(raw.data(), raw.size());
        std::string hex(bytes * 2 + 1, '\0');
        sodium_bin2hex(hex.data(), hex.size(), raw.data(), raw.size());
        sodium_memzero(raw.data(), raw.size());
        hex.resize(bytes * 2);
        return hex;
    }

    static void wipe(void* ptr, size_t size) {
        if (ptr != nullptr && size > 0) sodium_memzero(ptr, size);
    }
};

class Validator {
public:
    static std::string trim(const std::string& input) {
        size_t s = 0, e = input.size();
        while (s < e && std::string(" \t\r\n").find(input[s]) != std::string::npos) ++s;
        while (e > s && std::string(" \t\r\n").find(input[e - 1]) != std::string::npos) --e;
        return input.substr(s, e - s);
    }

    static std::string singleLine(const std::string& input) {
        std::string out;
        out.reserve(input.size());
        bool prevSpace = false;
        for (char ch : input) {
            if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
                if (!prevSpace && !out.empty()) { out.push_back(' '); prevSpace = true; }
            } else {
                out.push_back(ch);
                prevSpace = false;
            }
        }
        return trim(out);
    }

    static std::string lowerAscii(std::string s) {
        for (char& ch : s) { if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A')); }
        return s;
    }

    static bool decodeUtf8(const std::string& input, std::vector<uint32_t>& codepoints) {
        codepoints.clear();
        for (size_t i = 0; i < input.size();) {
            uint8_t c0 = static_cast<uint8_t>(input[i]);
            uint32_t cp = 0;
            size_t len = 0;
            if (c0 < 0x80) {
                if (c0 < 0x20 || c0 == 0x7F) return false;
                cp = c0; len = 1;
            } else if ((c0 & 0xE0) == 0xC0 && i + 1 < input.size()) {
                uint8_t c1 = static_cast<uint8_t>(input[i + 1]);
                if ((c1 & 0xC0) != 0x80) return false;
                cp = ((c0 & 0x1F) << 6) | (c1 & 0x3F);
                if (cp < 0x80) return false;
                len = 2;
            } else if ((c0 & 0xF0) == 0xE0 && i + 2 < input.size()) {
                uint8_t c1 = static_cast<uint8_t>(input[i + 1]), c2 = static_cast<uint8_t>(input[i + 2]);
                if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return false;
                cp = ((c0 & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F);
                if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
                len = 3;
            } else if ((c0 & 0xF8) == 0xF0 && i + 3 < input.size()) {
                uint8_t c1 = static_cast<uint8_t>(input[i + 1]), c2 = static_cast<uint8_t>(input[i + 2]), c3 = static_cast<uint8_t>(input[i + 3]);
                if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
                cp = ((c0 & 0x07) << 18) | ((c1 & 0x3F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F);
                if (cp < 0x10000 || cp > 0x10FFFF) return false;
                len = 4;
            } else {
                return false;
            }
            if (cp >= 0x80 && cp <= 0x9F) return false;
            codepoints.push_back(cp);
            i += len;
        }
        return true;
    }

    static bool isLetter(uint32_t cp) {
        return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') ||
               (cp >= 0x0410 && cp <= 0x044F) || cp == 0x0401 || cp == 0x0451;
    }

    static bool text(const std::string& value, size_t maxChars, bool allowEmpty, const std::string& fieldName, std::string& err) {
        std::vector<uint32_t> cps;
        if (!decodeUtf8(value, cps)) { err = "Ошибка: поле «" + fieldName + "» содержит недопустимые символы."; return false; }
        if (!allowEmpty && cps.empty()) { err = "Ошибка: поле «" + fieldName + "» не может быть пустым."; return false; }
        if (cps.size() > maxChars) { err = "Ошибка: поле «" + fieldName + "» длиннее допустимого предела (до " + std::to_string(maxChars) + " знаков)."; return false; }
        return true;
    }

    static bool inn(const std::string& value, std::string& err) {
        std::string digits = trim(value);
        if (digits.size() != 10) { err = "Ошибка: в поле «ИНН организации» должно быть ровно 10 цифр."; return false; }
        for (char ch : digits) {
            if (ch < '0' || ch > '9') { err = "Ошибка: поле «ИНН организации» должно состоять только из цифр."; return false; }
        }
        static constexpr int weights[9] = {2, 4, 10, 3, 5, 9, 4, 6, 8};
        int sum = 0;
        for (int i = 0; i < 9; ++i) sum += (digits[i] - '0') * weights[i];
        if ((sum % 11) % 10 != (digits[9] - '0')) { err = "Ошибка: неверная контрольная цифра в поле «ИНН организации»."; return false; }
        return true;
    }

    static bool date(const std::string& value, std::string& err) {
        std::string d = trim(value);
        if (d.size() != 10 || d[4] != '-' || d[7] != '-') { err = "Ошибка: дата должна быть в формате ГГГГ-ММ-ДД."; return false; }
        for (size_t i = 0; i < 10; ++i) {
            if (i != 4 && i != 7 && (d[i] < '0' || d[i] > '9')) { err = "Ошибка: дата должна быть в формате ГГГГ-ММ-ДД."; return false; }
        }
        int y = std::stoi(d.substr(0, 4)), m = std::stoi(d.substr(5, 2)), day = std::stoi(d.substr(8, 2));
        if (y < 1900 || y > 2100 || m < 1 || m > 12) { err = "Ошибка: указана некорректная дата."; return false; }
        static constexpr int monthDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        int maxDay = monthDays[m - 1] + ((m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) ? 1 : 0);
        if (day < 1 || day > maxDay) { err = "Ошибка: указан некорректный день месяца."; return false; }
        return true;
    }

    static std::string todayDate() {
        std::time_t now = std::time(nullptr);
        std::tm lt{};
        localtime_r(&now, &lt);
        char buf[48];
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday);
        return buf;
    }

    static bool login(const std::string& value, std::string& err) {
        std::string name = trim(value);
        std::vector<uint32_t> cps;
        if (!decodeUtf8(name, cps) || cps.size() < 3 || cps.size() > 20) {
            err = "Ошибка: имя пользователя должно содержать от 3 до 20 знаков.";
            return false;
        }
        for (uint32_t cp : cps) {
            if (!isLetter(cp) && !(cp >= '0' && cp <= '9') && cp != '_' && cp != '-') {
                err = "Ошибка: в имени пользователя допустимы только буквы, цифры, дефис и подчёркивание.";
                return false;
            }
        }
        return true;
    }

    static bool password(const std::string& value, std::string& err) {
        std::vector<uint32_t> cps;
        if (!decodeUtf8(value, cps) || cps.size() < 8) {
            err = "Ошибка: пароль должен содержать не менее 8 знаков (буквы и цифры).";
            return false;
        }
        bool hasLetter = false, hasDigit = false;
        for (uint32_t cp : cps) {
            if (cp >= '0' && cp <= '9') hasDigit = true;
            else if (isLetter(cp)) hasLetter = true;
        }
        if (!hasLetter || !hasDigit) {
            err = "Ошибка: пароль должен содержать одновременно буквы и цифры (не менее 8 знаков).";
            return false;
        }
        return true;
    }

    static bool safeName(const std::string& value, const std::string& label, std::string& err) {
        std::string name = trim(value);
        std::vector<uint32_t> cps;
        if (!decodeUtf8(name, cps) || cps.empty() || cps.size() > 60) {
            err = "Ошибка: " + label + " должно содержать от 1 до 60 знаков.";
            return false;
        }
        if (name.find("..") != std::string::npos || name.find_first_of("/\\:") != std::string::npos ||
            name.front() == '.' || name.back() == '.') {
            err = "Ошибка: " + label + " содержит запрещённые символы пути.";
            return false;
        }
        for (uint32_t cp : cps) {
            if (!isLetter(cp) && !(cp >= '0' && cp <= '9') && cp != '_' && cp != '-' && cp != '.' && cp != ' ') {
                err = "Ошибка: " + label + " содержит недопустимые символы.";
                return false;
            }
        }
        return true;
    }

    static bool csvName(const std::string& value, std::string& path, std::string& err) {
        path.clear();
        std::string name = trim(value);
        if (!safeName(name, "имя файла отчёта", err)) return false;
        std::string lower = lowerAscii(name);
        if (lower.size() < 4 || lower.compare(lower.size() - 4, 4, ".csv") != 0) name += ".csv";
        path = name;
        return true;
    }
};
