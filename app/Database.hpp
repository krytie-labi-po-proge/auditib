#pragma once

#include "Security.hpp"

#include <pqxx/pqxx>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

enum class Query {
    DatabaseExists,
    RoleExists,
    AuthCount,
    AuthFirst,
    AuthByLogin,
    CatalogCount,
    ControlsAll,
    AuditsCount,
    AuditsAll,
    AuditById,
    AuditsByInn,
    AuditsInProgress,
    PreviousCompletedAudit,
    AuditAnswersByAudit,
    AuditAnswersAll,
    ServerScanLatest,
    SelectionExists,
    SelectionMeta,
    SelectionItems,
    SelectionsList,
    CompanyByInn,
    CompletedAuditsByInnCount
};

struct DbConfig {
    std::string host = "127.0.0.1";
    std::string port = "5432";
    std::string dbName = "auditib";
    std::string user = "auditib";
    std::string password;
};

class QueryResult {
public:
    QueryResult() = default;
    explicit QueryResult(pqxx::result r) : result(std::move(r)) {}

    void reset(pqxx::result r) {
        result = std::move(r);
    }

    void clear() {
        result = pqxx::result();
    }

    int rows() const {
        return static_cast<int>(result.size());
    }

    int cols() const {
        return static_cast<int>(result.columns());
    }

    std::string str(int row, int col) const {
        if (row < 0 || col < 0 || row >= rows() || col >= cols()) {
            return "";
        }
        auto field = result[row][col];
        if (field.is_null()) {
            return "";
        }
        auto v = field.view();
        return std::string(v.data(), v.size());
    }

    int integer(int row, int col) const {
        std::string s = Validator::trim(str(row, col));
        if (s.empty()) {
            return 0;
        }
        try {
            return std::stoi(s);
        } catch (...) {
            return 0;
        }
    }

private:
    pqxx::result result;
};

class Database {
public:
    explicit Database(std::string sqlDirectory = "sql") : sqlDir(std::move(sqlDirectory)) {}
    ~Database() {
        disconnect();
        stopLocalCluster();
    }

    static std::string connString(const DbConfig& cfg) {
        std::string out;
        auto add = [&](const char* key, const std::string& val) {
            if (val.empty()) {
                return;
            }
            if (!out.empty()) {
                out.push_back(' ');
            }
            out += key;
            out += "='";
            for (char ch : val) {
                if (ch == '\'' || ch == '\\') {
                    out.push_back('\\');
                }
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
        if (!in.is_open()) {
            return false;
        }
        DbConfig loaded;
        std::string line;
        bool hasAny = false;
        while (std::getline(in, line)) {
            auto eq = line.find('=');
            if (eq == std::string::npos) {
                continue;
            }
            std::string key = Validator::trim(line.substr(0, eq));
            std::string val = line.substr(eq + 1);
            if (!val.empty() && val.back() == '\r') {
                val.pop_back();
            }
            if (key == "host") {
                loaded.host = val;
                hasAny = true;
            } else if (key == "port") {
                loaded.port = val;
                hasAny = true;
            } else if (key == "dbname") {
                loaded.dbName = val;
                hasAny = true;
            } else if (key == "user") {
                loaded.user = val;
                hasAny = true;
            } else if (key == "password") {
                loaded.password = val;
                hasAny = true;
            }
        }
        if (!hasAny || loaded.dbName.empty()) {
            return false;
        }
        cfg = std::move(loaded);
        return true;
    }

    bool saveConfig(const DbConfig& cfg) const {
        auto path = configFilePath();
        int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            return false;
        }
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
        DbConfig saved;
        bool hasSaved = loadConfig(saved);
        if (hasSaved) {
            activeCfg = saved;
            if (!saved.host.empty() && !isLocalHost(saved.host) && saved.host[0] != '/') {
                return connect(activeCfg, err);
            }
            if (connect(saved, err)) {
                activeCfg = saved;
                return true;
            }
        }

        std::string localErr;
        if (startLocalCluster(activeCfg, hasSaved ? &saved : nullptr, localErr)) {
            err.clear();
            return true;
        }

        std::string port = activeCfg.port.empty() ? "5432" : activeCfg.port;
        std::string dbName = activeCfg.dbName.empty() ? "auditib" : activeCfg.dbName;

        DbConfig provisioned;
        provisioned.port = port;
        provisioned.dbName = dbName;
        if (provisionOwnRole(provisioned)) {
            std::string ignored;
            if (connect(provisioned, ignored)) {
                activeCfg = provisioned;
                saveConfig(activeCfg);
                return true;
            }
            provisioned.host.clear();
            if (connect(provisioned, ignored)) {
                activeCfg = provisioned;
                saveConfig(activeCfg);
                return true;
            }
        }

        DbConfig peerCfg;
        peerCfg.host.clear();
        peerCfg.port = port;
        peerCfg.dbName = dbName;
        peerCfg.user.clear();
        peerCfg.password.clear();

        std::string peerErr;
        if (connect(peerCfg, peerErr)) {
            activeCfg = peerCfg;
            saveConfig(activeCfg);
            return true;
        }

        if (err.empty()) {
            if (!localErr.empty()) {
                err = localErr;
            } else if (!peerErr.empty()) {
                err = peerErr;
            } else {
                err = "Укажите параметры подключения к PostgreSQL.";
            }
        }
        return false;
    }

    bool connect(DbConfig& config, std::string& err) {
        config.host = Validator::trim(config.host);
        config.port = Validator::trim(config.port);
        config.dbName = Validator::trim(config.dbName);
        config.user = Validator::trim(config.user);
        if (config.dbName.empty()) {
            err = "Ошибка: укажите название базы данных.";
            return false;
        }

        if (connectSingle(config, err)) {
            return true;
        }

        if (isLocalHost(config.host) && config.password.empty()) {
            DbConfig localCfg = config;
            localCfg.host.clear();
            std::string localErr;
            if (connectSingle(localCfg, localErr)) {
                config = localCfg;
                err.clear();
                return true;
            }
        }
        return false;
    }

    void disconnect() {
        rollback();
        conn.reset();
    }

    bool isConnected() const {
        return conn != nullptr && conn->is_open();
    }

    bool escapeId(const std::string& id, std::string& escaped, std::string& err) const {
        if (!isConnected()) {
            err = "Ошибка: нет подключения к базе данных.";
            return false;
        }
        try {
            escaped = conn->quote_name(id);
            return true;
        } catch (const std::exception&) {
            err = "Ошибка: не удалось экранировать имя поля в запросе.";
            return false;
        }
    }

    bool exec(const std::string& sql, const std::vector<std::string>& params, QueryResult& result, std::string& err) const {
        result.clear();
        if (!isConnected()) {
            err = "Ошибка: нет подключения к базе данных.";
            return false;
        }
        try {
            if (activeTx != nullptr) {
                result.reset(runOnTx(*activeTx, sql, params));
            } else {
                pqxx::nontransaction tx(*conn);
                result.reset(runOnTx(tx, sql, params));
            }
            return true;
        } catch (const std::exception& ex) {
            std::string detail = classifyError(ex.what());
            err = detail.empty() ? "Ошибка: не удалось выполнить запрос к базе данных." : detail;
            return false;
        }
    }

    bool select(Query query, const std::vector<std::string>& params, QueryResult& result, std::string& err) const {
        std::string sql;
        if (!getSelectSql(query, sql, err) || !exec(sql, params, result, err)) {
            return false;
        }
        if (result.cols() == 0) {
            err = "Ошибка: запрос выборки не вернул данных.";
            return false;
        }
        return true;
    }

    bool initSchema(std::string& err) const {
        if (!isConnected()) {
            err = "Ошибка: нет подключения к базе данных.";
            return false;
        }
        std::string sql;
        if (!readSqlFile("schema.sql", sql, err)) {
            return false;
        }
        try {
            pqxx::work tx(*conn);
            tx.exec(sql);
            tx.commit();
            return true;
        } catch (const std::exception& ex) {
            std::string detail = classifyError(ex.what());
            err = detail.empty() ? "Ошибка: не удалось создать таблицы базы данных." : detail;
            return false;
        }
    }

    bool begin(std::string& err) const {
        if (!isConnected() || activeTx != nullptr) {
            err = "Ошибка: не удалось открыть транзакцию базы данных.";
            return false;
        }
        try {
            activeTx = std::make_unique<pqxx::work>(*conn);
            return true;
        } catch (const std::exception&) {
            err = "Ошибка: не удалось открыть транзакцию базы данных.";
            return false;
        }
    }

    bool commit(std::string& err) const {
        if (activeTx == nullptr) {
            return true;
        }
        try {
            activeTx->commit();
            activeTx.reset();
            return true;
        } catch (const std::exception&) {
            rollback();
            err = "Ошибка: не удалось зафиксировать изменения в базе данных.";
            return false;
        }
    }

    void rollback() const {
        if (activeTx == nullptr) {
            return;
        }
        try {
            activeTx->abort();
        } catch (const std::exception&) {}
        activeTx.reset();
    }

private:
    std::string sqlDir;
    mutable std::vector<std::string> queries;
    std::unique_ptr<pqxx::connection> conn;
    mutable std::unique_ptr<pqxx::work> activeTx;
    bool startedLocalCluster = false;
    std::string localPgCtl;
    std::filesystem::path localPgData;

    static bool isLocalHost(const std::string& host) {
        return host == "127.0.0.1" || host == "localhost" || host == "::1";
    }

    static int runProcess(const std::vector<std::string>& args) {
        if (args.empty()) {
            return -1;
        }
        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);

        pid_t pid = fork();
        if (pid < 0) {
            return -1;
        }
        if (pid == 0) {
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) {
                dup2(dn, 0);
                dup2(dn, 1);
                dup2(dn, 2);
                if (dn > 2) {
                    close(dn);
                }
            }
            execv(argv[0], argv.data());
            _exit(127);
        }

        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                return -1;
            }
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }

    static std::string findPgBin(const std::string& binName) {
        if (const char* pathEnv = std::getenv("PATH")) {
            std::istringstream ss(pathEnv);
            std::string dir;
            while (std::getline(ss, dir, ':')) {
                if (dir.empty()) {
                    continue;
                }
                std::filesystem::path cand = std::filesystem::path(dir) / binName;
                if (access(cand.c_str(), X_OK) == 0) {
                    return cand.string();
                }
            }
        }
        for (const char* base : {"/usr/bin", "/usr/local/bin"}) {
            std::filesystem::path cand = std::filesystem::path(base) / binName;
            if (access(cand.c_str(), X_OK) == 0) {
                return cand.string();
            }
        }
        std::error_code ec;
        std::vector<std::filesystem::path> extraDirs;
        if (std::filesystem::is_directory("/usr/lib/postgresql", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/usr/lib/postgresql", ec)) {
                if (entry.is_directory(ec)) {
                    extraDirs.push_back(entry.path() / "bin");
                }
            }
        }
        if (std::filesystem::is_directory("/usr", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/usr", ec)) {
                std::string name = entry.path().filename().string();
                if (name.rfind("pgsql-", 0) == 0 && entry.is_directory(ec)) {
                    extraDirs.push_back(entry.path() / "bin");
                }
            }
        }
        std::sort(extraDirs.begin(), extraDirs.end(), std::greater<std::filesystem::path>());
        for (const auto& d : extraDirs) {
            std::filesystem::path cand = d / binName;
            if (access(cand.c_str(), X_OK) == 0) {
                return cand.string();
            }
        }
        return "";
    }

    static std::string shellSingleQuote(const std::string& s) {
        std::string out = "'";
        for (char c : s) {
            if (c == '\'') {
                out += "'\\''";
            } else {
                out.push_back(c);
            }
        }
        out.push_back('\'');
        return out;
    }

    static bool readPostmasterPid(const std::filesystem::path& pgdata, std::string& port, std::string& sockDir) {
        std::ifstream in(pgdata / "postmaster.pid");
        if (!in.is_open()) {
            return false;
        }
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(in, line) && lines.size() < 6) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            lines.push_back(line);
        }
        if (lines.size() < 5) {
            return false;
        }
        port = Validator::trim(lines[3]);
        sockDir = Validator::trim(lines[4]);
        return !port.empty();
    }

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
            if (std::filesystem::exists(p, ec)) {
                return p;
            }
        }
        return std::filesystem::path(sqlDir) / fileName;
    }

    std::filesystem::path projectRootDir() const {
        std::error_code ec;
        auto schemaPath = std::filesystem::weakly_canonical(findSqlFile("schema.sql"), ec);
        if (!ec && schemaPath.has_parent_path() && schemaPath.parent_path().has_parent_path()) {
            return schemaPath.parent_path().parent_path();
        }
        return std::filesystem::current_path(ec);
    }

    std::filesystem::path configFilePath() const {
        return projectRootDir() / "db.conf";
    }

    void stopLocalCluster() {
        if (!startedLocalCluster || localPgCtl.empty() || localPgData.empty()) {
            return;
        }
        runProcess({localPgCtl, "-D", localPgData.string(), "-m", "fast", "-w", "stop"});
        startedLocalCluster = false;
    }

    bool startLocalCluster(DbConfig& activeCfg, const DbConfig* savedCfg, std::string& err) {
        if (geteuid() == 0) {
            return false;
        }
        std::string initdb = findPgBin("initdb");
        std::string pgctl = findPgBin("pg_ctl");
        if (initdb.empty() || pgctl.empty()) {
            return false;
        }

        std::error_code ec;
        std::filesystem::path root = projectRootDir();
        std::filesystem::path pgdata = root / "pgdata";
        std::filesystem::path sockDir = pgdata;
        if ((pgdata / ".s.PGSQL.54329").string().size() >= 96) {
            sockDir = std::filesystem::path("/tmp") / ("auditib_pg_" + std::to_string(getuid()));
            std::filesystem::create_directories(sockDir, ec);
            chmod(sockDir.c_str(), 0700);
        }

        std::string initPass;
        if (!std::filesystem::exists(pgdata / "PG_VERSION", ec)) {
            if (std::filesystem::exists(pgdata, ec)) {
                std::filesystem::remove_all(pgdata, ec);
            }
            initPass = Password::randomHex(16);
            if (initPass.empty()) {
                return false;
            }
            std::filesystem::path pwFile = root / ".pgpass.tmp";
            int fd = open(pwFile.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd < 0) {
                return false;
            }
            fchmod(fd, 0600);
            std::string pwLine = initPass + "\n";
            ssize_t wr = write(fd, pwLine.data(), pwLine.size());
            close(fd);
            Password::wipe(pwLine.data(), pwLine.size());
            if (wr <= 0) {
                std::filesystem::remove(pwFile, ec);
                return false;
            }

            int rc = runProcess({
                initdb, "-D", pgdata.string(), "-U", "auditib",
                "-E", "UTF8", "--no-locale",
                "--auth-local=trust", "--auth-host=scram-sha-256",
                "--pwfile=" + pwFile.string()
            });
            std::filesystem::remove(pwFile, ec);
            if (rc != 0 || !std::filesystem::exists(pgdata / "PG_VERSION", ec)) {
                Password::wipe(initPass.data(), initPass.size());
                err = "Ошибка: не удалось инициализировать локальную базу данных pgdata.";
                return false;
            }
        }

        std::string activePort;
        std::string activeSock = sockDir.string();
        bool running = (runProcess({pgctl, "-D", pgdata.string(), "status"}) == 0);
        if (running) {
            if (!readPostmasterPid(pgdata, activePort, activeSock)) {
                activePort = "54329";
            }
            if (activeSock.empty()) {
                activeSock = sockDir.string();
            }
        } else {
            std::vector<int> ports;
            if (savedCfg != nullptr && !savedCfg->port.empty()) {
                try {
                    int sp = std::stoi(savedCfg->port);
                    if (sp >= 1024 && sp <= 65535 && sp != 5432) {
                        ports.push_back(sp);
                    }
                } catch (...) {}
            }
            for (int p = 54329; p <= 54338; ++p) {
                if (std::find(ports.begin(), ports.end(), p) == ports.end()) {
                    ports.push_back(p);
                }
            }
            std::string logPath = (pgdata / "postgresql.log").string();
            for (int p : ports) {
                std::string pStr = std::to_string(p);
                std::string opts = "-h 127.0.0.1 -p " + pStr + " -k " + shellSingleQuote(sockDir.string());
                int rc = runProcess({pgctl, "-D", pgdata.string(), "-l", logPath, "-w", "-t", "15", "-o", opts, "start"});
                if (rc == 0) {
                    activePort = pStr;
                    activeSock = sockDir.string();
                    running = true;
                    startedLocalCluster = true;
                    localPgCtl = pgctl;
                    localPgData = pgdata;
                    break;
                }
            }
            if (!running) {
                Password::wipe(initPass.data(), initPass.size());
                err = "Ошибка: не удалось запустить локальный сервер PostgreSQL в папке pgdata.";
                return false;
            }
        }

        std::string dbName = (savedCfg != nullptr && !savedCfg->dbName.empty()) ? savedCfg->dbName : "auditib";
        DbConfig cfg;
        cfg.host = "127.0.0.1";
        cfg.port = activePort;
        cfg.dbName = dbName;
        cfg.user = "auditib";
        if (!initPass.empty()) {
            cfg.password = initPass;
        } else if (savedCfg != nullptr && savedCfg->user == "auditib" && !savedCfg->password.empty()) {
            cfg.password = savedCfg->password;
        }

        std::string ignored;
        if (!cfg.password.empty() && connect(cfg, ignored)) {
            activeCfg = cfg;
            saveConfig(activeCfg);
            return true;
        }

        DbConfig sockAdmin;
        sockAdmin.host = activeSock;
        sockAdmin.port = activePort;
        sockAdmin.dbName = "postgres";
        sockAdmin.user = "auditib";
        sockAdmin.password.clear();

        auto admin = openMaintenance(sockAdmin);
        if (admin != nullptr) {
            std::string newPass = Password::randomHex(16);
            std::string dbSql;
            std::string qErr;
            if (!newPass.empty() && getSelectSql(Query::DatabaseExists, dbSql, qErr)) {
                try {
                    pqxx::nontransaction tx(*admin);
                    tx.exec("ALTER ROLE " + admin->quote_name("auditib") +
                            " WITH LOGIN PASSWORD " + admin->quote(newPass) + " CREATEDB");
                    QueryResult dbRes(runOnTx(tx, dbSql, {dbName}));
                    if (dbRes.rows() == 0 || dbRes.integer(0, 0) == 0) {
                        tx.exec("CREATE DATABASE " + admin->quote_name(dbName) +
                                " OWNER " + admin->quote_name("auditib"));
                    }
                    cfg.password = newPass;
                } catch (const std::exception&) {}
            }
        }

        if (!cfg.password.empty() && connect(cfg, ignored)) {
            activeCfg = cfg;
            saveConfig(activeCfg);
            return true;
        }

        DbConfig sockCfg;
        sockCfg.host = activeSock;
        sockCfg.port = activePort;
        sockCfg.dbName = dbName;
        sockCfg.user = "auditib";
        sockCfg.password.clear();
        if (connect(sockCfg, err)) {
            activeCfg = sockCfg;
            saveConfig(activeCfg);
            return true;
        }
        return false;
    }

    std::unique_ptr<pqxx::connection> openMaintenance(const DbConfig& baseCfg) const {
        static const char* maintDbs[] = {"postgres", "template1"};
        for (const char* mdb : maintDbs) {
            if (baseCfg.dbName == mdb) {
                try {
                    auto cand = std::make_unique<pqxx::connection>(connString(baseCfg));
                    if (cand->is_open()) {
                        return cand;
                    }
                } catch (const std::exception&) {}
                continue;
            }
            try {
                DbConfig maint = baseCfg;
                maint.dbName = mdb;
                auto cand = std::make_unique<pqxx::connection>(connString(maint));
                if (cand->is_open()) {
                    return cand;
                }
            } catch (const std::exception&) {}
        }
        return nullptr;
    }

    bool connectSingle(const DbConfig& cfg, std::string& err) {
        std::string firstErr;
        if (openConnection(connString(cfg), firstErr)) {
            return true;
        }
        std::string createErr;
        if (ensureDatabase(cfg, createErr) && openConnection(connString(cfg), err)) {
            return true;
        }
        err = !createErr.empty() ? createErr : firstErr;
        return false;
    }

    bool provisionOwnRole(DbConfig& cfg) const {
        DbConfig adminCfg;
        adminCfg.host.clear();
        adminCfg.port = cfg.port;
        adminCfg.dbName.clear();
        adminCfg.user.clear();
        adminCfg.password.clear();

        auto admin = openMaintenance(adminCfg);
        if (admin == nullptr) {
            adminCfg.host = "127.0.0.1";
            admin = openMaintenance(adminCfg);
        }
        if (admin == nullptr) {
            return false;
        }

        std::string roleSql;
        std::string dbSql;
        std::string err;
        if (!getSelectSql(Query::RoleExists, roleSql, err) ||
            !getSelectSql(Query::DatabaseExists, dbSql, err)) {
            return false;
        }

        try {
            std::string pass = Password::randomHex(16);
            if (pass.empty()) {
                return false;
            }

            pqxx::nontransaction tx(*admin);
            QueryResult roleRes(runOnTx(tx, roleSql, {cfg.user}));
            if (roleRes.rows() > 0 && roleRes.integer(0, 0) > 0) {
                tx.exec("ALTER ROLE " + admin->quote_name(cfg.user) +
                        " WITH LOGIN PASSWORD " + admin->quote(pass) + " CREATEDB");
            } else {
                tx.exec("CREATE ROLE " + admin->quote_name(cfg.user) +
                        " WITH LOGIN PASSWORD " + admin->quote(pass) + " CREATEDB");
            }

            QueryResult dbRes(runOnTx(tx, dbSql, {cfg.dbName}));
            if (dbRes.rows() == 0 || dbRes.integer(0, 0) == 0) {
                tx.exec("CREATE DATABASE " + admin->quote_name(cfg.dbName) +
                        " OWNER " + admin->quote_name(cfg.user));
            } else {
                try {
                    tx.exec("ALTER DATABASE " + admin->quote_name(cfg.dbName) +
                            " OWNER TO " + admin->quote_name(cfg.user));
                } catch (const std::exception&) {}
            }
            cfg.password = pass;
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    bool readSqlFile(const std::string& fileName, std::string& content, std::string& err) const {
        std::ifstream in(findSqlFile(fileName), std::ios::in | std::ios::binary);
        if (!in.is_open()) {
            err = "Ошибка: не найден файл запросов в каталоге программы.";
            return false;
        }
        std::ostringstream buf;
        buf << in.rdbuf();
        content = Validator::trim(buf.str());
        if (content.empty()) {
            err = "Ошибка: файл запросов пуст.";
            return false;
        }
        return true;
    }

    bool getSelectSql(Query query, std::string& sql, std::string& err) const {
        if (queries.empty()) {
            std::string raw;
            if (!readSqlFile("queries.sql", raw, err)) {
                return false;
            }
            std::istringstream in(raw);
            std::string line;
            while (std::getline(in, line)) {
                std::string t = Validator::trim(line);
                if (!t.empty() && t.rfind("--", 0) != 0) {
                    queries.push_back(std::move(t));
                }
            }
        }
        size_t idx = static_cast<size_t>(query);
        if (idx >= queries.size()) {
            err = "Ошибка: в файле запросов не хватает строк.";
            return false;
        }
        sql = queries[idx];
        return true;
    }

    bool openConnection(const std::string& connInfo, std::string& err) {
        disconnect();
        try {
            conn = std::make_unique<pqxx::connection>(connInfo);
            if (!conn->is_open()) {
                disconnect();
                err = "Ошибка: не удалось подключиться к серверу базы данных.";
                return false;
            }
            return true;
        } catch (const std::exception& ex) {
            disconnect();
            std::string detail = classifyError(ex.what());
            err = detail.empty() ? "Ошибка: не удалось подключиться к серверу базы данных." : detail;
            return false;
        }
    }

    bool ensureDatabase(const DbConfig& cfg, std::string& err) const {
        if (cfg.dbName == "postgres" || cfg.dbName == "template1") {
            return false;
        }
        auto admin = openMaintenance(cfg);
        if (admin == nullptr) {
            return false;
        }

        std::string checkSql;
        if (!getSelectSql(Query::DatabaseExists, checkSql, err)) {
            return false;
        }
        try {
            pqxx::nontransaction tx(*admin);
            QueryResult res(runOnTx(tx, checkSql, {cfg.dbName}));
            if (res.rows() == 0 || res.integer(0, 0) == 0) {
                tx.exec("CREATE DATABASE " + admin->quote_name(cfg.dbName));
            }
            return true;
        } catch (const std::exception&) {
            err = "Ошибка: сервер доступен, но нет прав для создания базы данных.";
            return false;
        }
    }

    static std::string classifyError(const char* msg) {
        std::string s = Validator::lowerAscii(msg ? msg : "");
        if (s.find("role ") != std::string::npos && s.find("does not exist") != std::string::npos) {
            return "Ошибка: указанный пользователь базы данных не существует.";
        }
        if (s.find("database ") != std::string::npos && s.find("does not exist") != std::string::npos) {
            return "Ошибка: база данных не существует и не может быть создана с указанными правами.";
        }
        if (s.find("authentication failed") != std::string::npos ||
            s.find("no password") != std::string::npos ||
            s.find("fe_sendauth") != std::string::npos) {
            return "Ошибка: неверный пользователь или пароль для входа в базу данных.";
        }
        if (s.find("connection refused") != std::string::npos ||
            s.find("could not connect") != std::string::npos ||
            s.find("could not translate host") != std::string::npos ||
            s.find("no such file or directory") != std::string::npos) {
            return "Ошибка: сервер базы данных не отвечает. Проверьте службу, адрес и порт.";
        }
        if (s.find("permission denied") != std::string::npos) {
            return "Ошибка: недостаточно прав пользователя базы данных.";
        }
        return "";
    }

    static pqxx::result runOnTx(pqxx::transaction_base& tx, const std::string& sql, const std::vector<std::string>& params) {
        if (params.empty()) {
            return tx.exec(sql);
        }
        pqxx::params pqParams;
        pqParams.reserve(params.size());
        for (const auto& p : params) {
            pqParams.append(p);
        }
        return tx.exec(sql, pqParams);
    }
};
