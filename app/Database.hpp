#pragma once

#include "Security.hpp"

#include <pqxx/pqxx>

#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

enum class Query {
    DatabaseExists, RoleExists, AuthCount, AuthFirst, AuthByLogin, CatalogCount, ControlsAll,
    AuditsCount, AuditsAll, AuditById, AuditsByInn, AuditsInProgress, PreviousCompletedAudit,
    AuditAnswersByAudit, AuditAnswersAll, ServerScanLatest, SelectionExists, SelectionMeta,
    SelectionItems, SelectionsList, CompanyByInn, CompletedAuditsByInnCount
};

struct DbConfig {
    std::string host = "127.0.0.1", port = "5432", dbName = "auditib", user = "auditib", password;
};

class QueryResult {
public:
    QueryResult() = default;
    QueryResult(pqxx::result r) : result(std::move(r)) {}
    void reset(pqxx::result r) { result = std::move(r); }
    void clear() { result = pqxx::result(); }

    int rows() const { return static_cast<int>(result.size()); }
    int cols() const { return static_cast<int>(result.columns()); }

    std::string str(int row, int col) const {
        if (row < 0 || col < 0 || row >= rows() || col >= cols()) return "";
        auto field = result[row][col];
        if (field.is_null()) return "";
        auto v = field.view();
        return std::string(v.data(), v.size());
    }

    int integer(int row, int col) const {
        std::string s = Validator::trim(str(row, col));
        if (s.empty()) return 0;
        try { return std::stoi(s); } catch (...) { return 0; }
    }

private:
    pqxx::result result;
};

class Database {
public:
    Database(std::string sqlDirectory = "sql") : sqlDir(std::move(sqlDirectory)) {}
    ~Database() { disconnect(); }

    static std::string connString(const DbConfig& cfg) {
        std::string out;
        auto add = [&](const char* key, const std::string& val) {
            if (val.empty()) return;
            if (!out.empty()) out.push_back(' ');
            out += key;
            out += "='";
            for (char ch : val) {
                if (ch == '\'' || ch == '\\') out.push_back('\\');
                out.push_back(ch);
            }
            out.push_back('\'');
        };
        add("host", Validator::trim(cfg.host));
        add("port", Validator::trim(cfg.port));
        add("dbname", Validator::trim(cfg.dbName));
        add("user", Validator::trim(cfg.user));
        add("password", cfg.password);
        add("connect_timeout", "5");
        return out;
    }

    bool loadConfig(DbConfig& cfg) const {
        std::ifstream in(configFilePath());
        if (!in.is_open()) return false;
        DbConfig loaded;
        std::string line;
        bool hasAny = false;
        while (std::getline(in, line)) {
            auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            std::string key = Validator::trim(line.substr(0, eq));
            std::string val = line.substr(eq + 1);
            if (!val.empty() && val.back() == '\r') val.pop_back();
            if (key == "host") { loaded.host = val; hasAny = true; }
            else if (key == "port") { loaded.port = val; hasAny = true; }
            else if (key == "dbname") { loaded.dbName = val; hasAny = true; }
            else if (key == "user") { loaded.user = val; hasAny = true; }
            else if (key == "password") { loaded.password = val; hasAny = true; }
        }
        if (!hasAny || loaded.dbName.empty()) return false;
        cfg = std::move(loaded);
        return true;
    }

    bool saveConfig(const DbConfig& cfg) const {
        auto path = configFilePath();
        int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return false;
        fchmod(fd, 0600);
        std::string data =
            "host=" + Validator::trim(cfg.host) + "\n"
            "port=" + Validator::trim(cfg.port) + "\n"
            "dbname=" + Validator::trim(cfg.dbName) + "\n"
            "user=" + Validator::trim(cfg.user) + "\n"
            "password=" + cfg.password + "\n";
        ssize_t written = write(fd, data.data(), data.size());
        close(fd);
        return written == static_cast<ssize_t>(data.size());
    }

    bool connectAuto(DbConfig& activeCfg, std::string& err) {
        if (loadConfig(activeCfg)) {
            return connect(activeCfg, err);
        }

        DbConfig provisioned;
        if (provisionOwnRole(provisioned)) {
            std::string ignored;
            if (connect(provisioned, ignored)) {
                activeCfg = provisioned;
                saveConfig(activeCfg);
                return true;
            }
        }

        DbConfig peerCfg{"", activeCfg.port, activeCfg.dbName, "", ""};
        if (connect(peerCfg, err)) {
            activeCfg = peerCfg;
            saveConfig(activeCfg);
            return true;
        }
        return false;
    }

    bool connect(const DbConfig& config, std::string& err) {
        DbConfig cfg = config;
        cfg.host = Validator::trim(cfg.host);
        cfg.port = Validator::trim(cfg.port);
        cfg.dbName = Validator::trim(cfg.dbName);
        cfg.user = Validator::trim(cfg.user);
        if (cfg.dbName.empty()) { err = "Ошибка: укажите название базы данных."; return false; }

        std::string firstErr;
        if (openConnection(connString(cfg), firstErr)) return true;
        std::string createErr;
        if (ensureDatabase(cfg, createErr) && openConnection(connString(cfg), err)) return true;
        err = !createErr.empty() ? createErr : firstErr;
        return false;
    }

    void disconnect() { rollback(); conn.reset(); }
    bool isConnected() const { return conn != nullptr && conn->is_open(); }

    bool escapeId(const std::string& id, std::string& escaped, std::string& err) const {
        if (!isConnected()) { err = "Ошибка: нет подключения к базе данных."; return false; }
        try { escaped = conn->quote_name(id); return true; }
        catch (const std::exception&) { err = "Ошибка: не удалось экранировать имя поля в запросе."; return false; }
    }

    bool exec(const std::string& sql, const std::vector<std::string>& params, QueryResult& result, std::string& err) const {
        result.clear();
        if (!isConnected()) { err = "Ошибка: нет подключения к базе данных."; return false; }
        try {
            if (activeTx != nullptr) {
                result.reset(runOnTx(*activeTx, sql, params));
            } else {
                pqxx::nontransaction tx(*conn);
                result.reset(runOnTx(tx, sql, params));
            }
            return true;
        } catch (const std::exception&) {
            err = "Ошибка: не удалось выполнить запрос к базе данных.";
            return false;
        }
    }

    bool select(Query query, const std::vector<std::string>& params, QueryResult& result, std::string& err) const {
        std::string sql;
        if (!getSelectSql(query, sql, err) || !exec(sql, params, result, err)) return false;
        if (result.cols() == 0) { err = "Ошибка: запрос выборки не вернул данных."; return false; }
        return true;
    }

    bool initSchema(std::string& err) const {
        if (!isConnected()) { err = "Ошибка: нет подключения к базе данных."; return false; }
        std::string sql;
        if (!readSqlFile("schema.sql", sql, err)) return false;
        try {
            pqxx::work tx(*conn);
            tx.exec(sql);
            tx.commit();
            return true;
        } catch (const std::exception&) {
            err = "Ошибка: не удалось создать таблицы базы данных.";
            return false;
        }
    }

    bool begin(std::string& err) const {
        if (!isConnected() || activeTx != nullptr) { err = "Ошибка: не удалось открыть транзакцию базы данных."; return false; }
        try { activeTx = std::make_unique<pqxx::work>(*conn); return true; }
        catch (const std::exception&) { err = "Ошибка: не удалось открыть транзакцию базы данных."; return false; }
    }

    bool commit(std::string& err) const {
        if (activeTx == nullptr) return true;
        try { activeTx->commit(); activeTx.reset(); return true; }
        catch (const std::exception&) { rollback(); err = "Ошибка: не удалось зафиксировать изменения в базе данных."; return false; }
    }

    void rollback() const {
        if (activeTx == nullptr) return;
        try { activeTx->abort(); } catch (const std::exception&) {}
        activeTx.reset();
    }

private:
    std::string sqlDir;
    mutable std::vector<std::string> queries;
    std::unique_ptr<pqxx::connection> conn;
    mutable std::unique_ptr<pqxx::work> activeTx;

    std::filesystem::path findSqlFile(const std::string& fileName) const {
        std::vector<std::filesystem::path> dirs = {sqlDir, std::filesystem::path("..") / sqlDir};
        std::error_code ec;
        auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
        if (!ec && !exe.empty()) {
            dirs.push_back(exe.parent_path() / sqlDir);
            dirs.push_back(exe.parent_path().parent_path() / sqlDir);
        }
        for (const auto& d : dirs) {
            auto p = d / fileName;
            if (std::filesystem::exists(p, ec)) return p;
        }
        return std::filesystem::path(sqlDir) / fileName;
    }

    std::filesystem::path configFilePath() const {
        std::error_code ec;
        auto schemaPath = std::filesystem::weakly_canonical(findSqlFile("schema.sql"), ec);
        if (!ec && schemaPath.has_parent_path() && schemaPath.parent_path().has_parent_path()) {
            return schemaPath.parent_path().parent_path() / "db.conf";
        }
        return std::filesystem::current_path(ec) / "db.conf";
    }

    bool provisionOwnRole(DbConfig& cfg) const {
        try {
            pqxx::connection admin(connString({"", "5432", "template1", "", ""}));
            if (!admin.is_open()) return false;

            std::string roleSql, dbSql, err;
            if (!getSelectSql(Query::RoleExists, roleSql, err) || !getSelectSql(Query::DatabaseExists, dbSql, err)) {
                return false;
            }

            pqxx::nontransaction tx(admin);
            QueryResult roleRes(runOnTx(tx, roleSql, {cfg.user}));
            if (roleRes.rows() > 0 && roleRes.integer(0, 0) > 0) return false;

            std::string pass = Password::randomHex(16);
            if (pass.empty()) return false;

            tx.exec("CREATE ROLE " + admin.quote_name(cfg.user) + " WITH LOGIN PASSWORD " + admin.quote(pass) + " CREATEDB");
            QueryResult dbRes(runOnTx(tx, dbSql, {cfg.dbName}));
            if (dbRes.rows() == 0 || dbRes.integer(0, 0) == 0) {
                tx.exec("CREATE DATABASE " + admin.quote_name(cfg.dbName) + " OWNER " + admin.quote_name(cfg.user));
            }
            cfg.password = pass;
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    bool readSqlFile(const std::string& fileName, std::string& content, std::string& err) const {
        std::ifstream in(findSqlFile(fileName), std::ios::in | std::ios::binary);
        if (!in.is_open()) { err = "Ошибка: не найден файл запросов в каталоге программы."; return false; }
        std::ostringstream buf;
        buf << in.rdbuf();
        content = Validator::trim(buf.str());
        if (content.empty()) { err = "Ошибка: файл запросов пуст."; return false; }
        return true;
    }

    bool getSelectSql(Query query, std::string& sql, std::string& err) const {
        if (queries.empty()) {
            std::string raw;
            if (!readSqlFile("queries.sql", raw, err)) return false;
            std::istringstream in(raw);
            std::string line;
            while (std::getline(in, line)) {
                std::string t = Validator::trim(line);
                if (!t.empty()) queries.push_back(std::move(t));
            }
        }
        size_t idx = static_cast<size_t>(query);
        if (idx >= queries.size()) { err = "Ошибка: в файле запросов не хватает строк."; return false; }
        sql = queries[idx];
        return true;
    }

    bool openConnection(const std::string& connInfo, std::string& err) {
        disconnect();
        try {
            conn = std::make_unique<pqxx::connection>(connInfo);
            if (!conn->is_open()) { disconnect(); err = "Ошибка: не удалось подключиться к серверу базы данных."; return false; }
            return true;
        } catch (const std::exception& ex) {
            disconnect();
            err = classifyError(ex.what());
            return false;
        }
    }

    bool ensureDatabase(const DbConfig& cfg, std::string& err) const {
        if (cfg.dbName == "template1") return false;
        std::unique_ptr<pqxx::connection> admin;
        try {
            DbConfig maint = cfg;
            maint.dbName = "template1";
            auto cand = std::make_unique<pqxx::connection>(connString(maint));
            if (cand->is_open()) admin = std::move(cand);
        } catch (const std::exception&) {}
        if (admin == nullptr) return false;

        std::string checkSql;
        if (!getSelectSql(Query::DatabaseExists, checkSql, err)) return false;
        try {
            pqxx::nontransaction tx(*admin);
            QueryResult res(runOnTx(tx, checkSql, {cfg.dbName}));
            if (res.rows() == 0 || res.integer(0, 0) == 0) tx.exec("CREATE DATABASE " + admin->quote_name(cfg.dbName));
            return true;
        } catch (const std::exception&) {
            err = "Ошибка: сервер доступен, но нет прав для автоматического создания базы данных.";
            return false;
        }
    }

    static std::string classifyError(const char* msg) {
        std::string s = Validator::lowerAscii(msg ? msg : "");
        if (s.find("authentication failed") != std::string::npos || s.find("no password") != std::string::npos ||
            s.find("fe_sendauth") != std::string::npos || (s.find("role ") != std::string::npos && s.find("does not exist") != std::string::npos)) {
            return "Ошибка: неверный пользователь или пароль для входа в базу данных.";
        }
        if (s.find("connection refused") != std::string::npos || s.find("could not connect") != std::string::npos ||
            s.find("could not translate host") != std::string::npos) {
            return "Ошибка: сервер базы данных не отвечает. Проверьте службу, адрес и порт.";
        }
        if (s.find("permission denied") != std::string::npos) return "Ошибка: недостаточно прав пользователя базы данных.";
        return "Ошибка: не удалось подключиться к серверу базы данных.";
    }

    static pqxx::result runOnTx(pqxx::transaction_base& tx, const std::string& sql, const std::vector<std::string>& params) {
        if (params.empty()) return tx.exec(sql);
        pqxx::params pqParams;
        pqParams.reserve(params.size());
        for (const auto& p : params) pqParams.append(p);
        return tx.exec(sql, pqParams);
    }
};
