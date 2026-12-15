#pragma once

#include "AuditLogic.hpp"
#include "Database.hpp"
#include "Models.hpp"
#include "Security.hpp"

#include <string>
#include <unordered_map>
#include <vector>

class Auth {
public:
    Auth(Database& database) : db(database) {}

    bool exists() const {
        std::string err;
        QueryResult res;
        return db.select(Query::AuthCount, {}, res, err) && res.rows() > 0 && res.integer(0, 0) > 0;
    }

    bool isLocked() const { return remainingAttempts <= 0; }
    const std::string& currentUser() const { return activeUser; }

    bool checkIntegrity(std::string& err) const {
        QueryResult res;
        if (!db.select(Query::AuthFirst, {}, res, err)) return false;
        if (res.rows() == 0) { err = "Ошибка: учётные данные не найдены в базе данных."; return false; }
        User user;
        return parseRow(res, user, err);
    }

    bool create(const std::string& login, const std::string& password, const std::string& passwordRepeat, std::string& err) {
        if (exists()) { err = "Ошибка: учётная запись уже создана."; return false; }
        std::string cleanLogin = Validator::trim(login);
        if (!Validator::login(cleanLogin, err) || !Validator::password(password, err)) return false;
        if (password != passwordRepeat) { err = "Ошибка: введённые пароли не совпадают."; return false; }

        std::string hash;
        if (!Password::hash(password, hash)) { err = "Ошибка: не удалось вычислить хеш пароля."; return false; }
        QueryResult res;
        return db.exec("INSERT INTO auth_users (login, password_hash) VALUES ($1, $2)", {cleanLogin, hash}, res, err);
    }

    bool verify(const std::string& login, const std::string& password, bool& corrupted, std::string& err) {
        corrupted = false;
        if (remainingAttempts <= 0) { err = "Ошибка: доступ закрыт. Программа завершает работу."; return false; }

        std::string cleanLogin = Validator::trim(login);
        QueryResult res;
        if (!db.select(Query::AuthByLogin, {cleanLogin}, res, err)) { corrupted = true; return false; }

        bool ok = false;
        if (res.rows() > 0) {
            User user;
            if (!parseRow(res, user, err)) { corrupted = true; return false; }
            ok = (cleanLogin == user.login) && Password::verify(user.passwordHash, password);
        } else {
            std::string ignoredHash;
            Password::hash(password, ignoredHash);
        }

        if (ok) {
            activeUser = cleanLogin;
            remainingAttempts = maxLoginAttempts;
            return true;
        }
        --remainingAttempts;
        err = remainingAttempts <= 0
            ? "Ошибка: доступ закрыт. Программа завершает работу."
            : "Ошибка: неверное имя пользователя или пароль. Осталось попыток: " + std::to_string(remainingAttempts) + ".";
        return false;
    }

private:
    Database& db;
    std::string activeUser;
    int remainingAttempts = maxLoginAttempts;

    static bool parseRow(const QueryResult& res, User& user, std::string& err) {
        user.login = Validator::trim(res.str(0, 0));
        user.passwordHash = Validator::trim(res.str(0, 1));
        if (user.login.empty() || !Password::isValidHash(user.passwordHash)) {
            err = "Ошибка: запись учётных данных повреждена. Вход невозможен.";
            return false;
        }
        return true;
    }
};

class Catalog {
public:
    Catalog(Database& database) : db(database) {}

    bool ensureDefault(std::string& err) {
        QueryResult res;
        if (db.select(Query::CatalogCount, {}, res, err) && res.rows() > 0 && res.integer(0, 0) > 0) return true;

        auto controls = AuditLogic::builtinControls();
        if (!db.begin(err)) return false;
        for (const auto& ctrl : controls) {
            if (!insertRow(ctrl, err)) { db.rollback(); return false; }
        }
        if (!db.commit(err)) { db.rollback(); return false; }
        return true;
    }

    bool load(std::vector<Control>& controls, int& version, std::string& err) const {
        controls.clear();
        version = 1;
        QueryResult rows;
        if (!db.select(Query::ControlsAll, {}, rows, err) || rows.rows() == 0) {
            if (err.empty()) err = "Ошибка: справочник требований пуст.";
            return false;
        }
        controls.reserve(rows.rows());
        for (int r = 0; r < rows.rows(); ++r) {
            Control c;
            c.slotId = rows.integer(r, 0);
            c.domainId = rows.integer(r, 1);
            c.controlNumber = rows.integer(r, 2);
            c.weight = rows.integer(r, 3);
            c.isMeasurable = rows.integer(r, 4) != 0;
            c.isCustom = rows.integer(r, 5) != 0;
            c.higherIsBetter = rows.integer(r, 6) != 0;
            c.partialThreshold = rows.integer(r, 7);
            c.yesThreshold = rows.integer(r, 8);
            c.addedVersion = rows.integer(r, 9);
            c.archivedVersion = rows.integer(r, 10);
            c.name = rows.str(r, 11);
            c.howToCheck = rows.str(r, 12);
            c.source = rows.str(r, 13);
            c.recommendation = rows.str(r, 14);
            c.measurePrompt = rows.str(r, 15);
            if (c.addedVersion > version) version = c.addedVersion;
            if (c.archivedVersion > version) version = c.archivedVersion;
            controls.push_back(std::move(c));
        }
        return true;
    }

    static bool validateNew(int domainId, const std::string& nameInput, int weight,
                            const std::string& howInput, const std::string& sourceInput, const std::string& recInput,
                            const std::vector<Control>& existing, std::string& err) {
        if (domainId < 1 || domainId > static_cast<int>(domainCount)) { err = "Ошибка: выберите раздел от 1 до 8."; return false; }
        if (weight < 1 || weight > 3) { err = "Ошибка: важность должна быть от 1 до 3."; return false; }
        if (existing.size() >= maxControls) { err = "Ошибка: достигнут предел в 96 требований."; return false; }

        std::string name = Validator::singleLine(nameInput);
        std::string how = Validator::singleLine(howInput);
        std::string src = Validator::singleLine(sourceInput);
        std::string rec = Validator::singleLine(recInput);
        if (src.empty()) src = "Внутренний документ компании";

        if (!Validator::text(name, 80, false, "Название требования", err) ||
            !Validator::text(how, 200, false, "Как проверить", err) ||
            !Validator::text(src, 60, false, "Нормативный источник", err) ||
            !Validator::text(rec, 200, false, "Рекомендация", err)) {
            return false;
        }
        for (const auto& c : existing) {
            if (c.domainId == domainId && c.name == name) {
                err = "Ошибка: в этом разделе уже есть требование с таким названием (" + c.code() + ").";
                return false;
            }
        }
        return true;
    }

    bool add(int domainId, const std::string& nameInput, int weight,
             const std::string& howInput, const std::string& sourceInput, const std::string& recInput,
             int& newVersion, std::string& newCode, std::string& err) {
        std::vector<Control> controls;
        int currentVersion = 0;
        if (!load(controls, currentVersion, err) ||
            !validateNew(domainId, nameInput, weight, howInput, sourceInput, recInput, controls, err)) {
            return false;
        }

        int maxNum = 0;
        bool usedSlots[maxControls]{};
        for (const auto& c : controls) {
            if (c.domainId == domainId && c.controlNumber > maxNum) maxNum = c.controlNumber;
            if (c.slotId >= 0 && c.slotId < static_cast<int>(maxControls)) usedSlots[c.slotId] = true;
        }
        int freeSlot = -1;
        for (int s = 0; s < static_cast<int>(maxControls); ++s) { if (!usedSlots[s]) { freeSlot = s; break; } }
        if (freeSlot < 0) { err = "Ошибка: достигнут предел в 96 требований."; return false; }

        Control ctrl;
        ctrl.slotId = freeSlot;
        ctrl.domainId = domainId;
        ctrl.controlNumber = maxNum + 1;
        ctrl.weight = weight;
        ctrl.isCustom = true;
        ctrl.addedVersion = currentVersion + 1;
        ctrl.name = Validator::singleLine(nameInput);
        ctrl.howToCheck = Validator::singleLine(howInput);
        ctrl.source = Validator::singleLine(sourceInput);
        if (ctrl.source.empty()) ctrl.source = "Внутренний документ компании";
        ctrl.recommendation = Validator::singleLine(recInput);

        if (!insertRow(ctrl, err)) return false;
        newVersion = ctrl.addedVersion;
        newCode = ctrl.code();
        return true;
    }

    bool editText(int slotId, ControlField field, const std::string& valueInput, std::string& err) {
        static const char* cols[] = {"name", "how_to_check", "source", "recommendation"};
        static const char* labels[] = {"Название требования", "Как проверить", "Нормативный источник", "Рекомендация"};
        static const size_t limits[] = {80, 200, 60, 200};
        int idx = static_cast<int>(field);
        if (idx < 0 || idx >= 4) { err = "Ошибка: неизвестное поле требования."; return false; }

        std::string val = Validator::singleLine(valueInput);
        if (!Validator::text(val, limits[idx], false, labels[idx], err)) return false;

        std::vector<Control> controls;
        int ver = 0;
        if (!load(controls, ver, err)) return false;
        const Control* target = findBySlot(controls, slotId);
        if (target == nullptr) { err = "Ошибка: требование не найдено."; return false; }

        if (field == ControlField::Name) {
            for (const auto& c : controls) {
                if (c.slotId != slotId && c.domainId == target->domainId && c.name == val) {
                    err = "Ошибка: в этом разделе уже есть требование с таким названием (" + c.code() + ").";
                    return false;
                }
            }
        }
        std::string escapedCol;
        if (!db.escapeId(cols[idx], escapedCol, err)) return false;
        QueryResult res;
        return db.exec("UPDATE controls SET " + escapedCol + " = $1 WHERE slot_id = $2", {val, std::to_string(slotId)}, res, err);
    }

    bool archive(int slotId, int& newVersion, std::string& err) {
        std::vector<Control> controls;
        int currentVersion = 0;
        if (!load(controls, currentVersion, err)) return false;
        const Control* target = findBySlot(controls, slotId);
        if (target == nullptr) { err = "Ошибка: требование не найдено."; return false; }
        if (target->isArchived()) { err = "Ошибка: требование уже в архиве."; return false; }

        size_t activeCount = 0;
        for (const auto& c : controls) { if (!c.isArchived()) ++activeCount; }
        if (activeCount <= 1) { err = "Ошибка: нельзя перенести в архив последнее активное требование."; return false; }

        int nextVer = currentVersion + 1;
        QueryResult res;
        if (!db.exec("UPDATE controls SET archived_version = $1 WHERE slot_id = $2",
                     {std::to_string(nextVer), std::to_string(slotId)}, res, err)) return false;
        newVersion = nextVer;
        return true;
    }

    static const Control* findByCode(const std::vector<Control>& controls, const std::string& code) {
        for (const auto& c : controls) { if (c.code() == code) return &c; }
        return nullptr;
    }

    static const Control* findBySlot(const std::vector<Control>& controls, int slotId) {
        if (slotId >= 0 && slotId < static_cast<int>(controls.size()) && controls[slotId].slotId == slotId) return &controls[slotId];
        for (const auto& c : controls) { if (c.slotId == slotId) return &c; }
        return nullptr;
    }

private:
    Database& db;

    bool insertRow(const Control& c, std::string& err) const {
        QueryResult res;
        return db.exec(
            "INSERT INTO controls (slot_id, domain_id, control_number, weight, is_measurable, is_custom, "
            "higher_is_better, partial_threshold, yes_threshold, added_version, archived_version, "
            "name, how_to_check, source, recommendation, measure_prompt) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
            {
                std::to_string(c.slotId), std::to_string(c.domainId), std::to_string(c.controlNumber),
                std::to_string(c.weight), c.isMeasurable ? "1" : "0", c.isCustom ? "1" : "0",
                c.higherIsBetter ? "1" : "0", std::to_string(c.partialThreshold), std::to_string(c.yesThreshold),
                std::to_string(c.addedVersion), std::to_string(c.archivedVersion),
                c.name, c.howToCheck, c.source, c.recommendation, c.measurePrompt
            }, res, err);
    }
};

class Audits {
public:
    Audits(Database& database) : db(database) {}

    static Audit parseRow(const QueryResult& res, int row) {
        Audit audit;
        audit.id = res.integer(row, 0);
        audit.catalogVersion = res.integer(row, 1);
        audit.status = static_cast<Status>(res.integer(row, 2));
        audit.inn = Validator::trim(res.str(row, 3));
        audit.startDate = Validator::trim(res.str(row, 4));
        audit.endDate = Validator::trim(res.str(row, 5));
        audit.companyName = res.str(row, 6);
        audit.auditor = res.str(row, 7);
        audit.comment = res.str(row, 8);
        return audit;
    }

    bool attachAnswers(std::vector<Audit>& list, std::string& err) const {
        if (list.empty()) return true;
        if (list.size() == 1) {
            QueryResult ansRes;
            if (!db.select(Query::AuditAnswersByAudit, {std::to_string(list[0].id)}, ansRes, err)) return false;
            for (int r = 0; r < ansRes.rows(); ++r) {
                list[0].setAnswer(ansRes.integer(r, 0), static_cast<Answer>(ansRes.integer(r, 1)));
            }
            return true;
        }
        std::unordered_map<int, size_t> byId;
        for (size_t i = 0; i < list.size(); ++i) byId[list[i].id] = i;
        QueryResult ansRes;
        if (!db.select(Query::AuditAnswersAll, {}, ansRes, err)) return false;
        for (int r = 0; r < ansRes.rows(); ++r) {
            auto it = byId.find(ansRes.integer(r, 0));
            if (it != byId.end()) {
                list[it->second].setAnswer(ansRes.integer(r, 1), static_cast<Answer>(ansRes.integer(r, 2)));
            }
        }
        return true;
    }

    bool loadAll(std::vector<Audit>& list, std::string& err) const { return loadQuery(Query::AuditsAll, {}, list, err); }
    bool loadInProgress(std::vector<Audit>& list, std::string& err) const { return loadQuery(Query::AuditsInProgress, {}, list, err); }

    bool findByInn(const std::string& innInput, std::vector<Audit>& list, std::string& err) const {
        std::string inn = Validator::trim(innInput);
        if (!Validator::inn(inn, err)) return false;
        return loadQuery(Query::AuditsByInn, {inn}, list, err);
    }

    bool getById(int id, Audit& audit, bool& found, std::string& err) const {
        found = false;
        std::vector<Audit> rows;
        if (!loadQuery(Query::AuditById, {std::to_string(id)}, rows, err)) return false;
        if (rows.empty()) return true;
        audit = std::move(rows[0]);
        found = true;
        return true;
    }

    bool findPreviousCompleted(const Audit& target, Audit& previous, bool& found, std::string& err) const {
        found = false;
        std::vector<Audit> rows;
        if (!loadQuery(Query::PreviousCompletedAudit, {target.inn, std::to_string(target.id), target.endDate}, rows, err)) return false;
        if (rows.empty()) return true;
        previous = std::move(rows[0]);
        found = true;
        return true;
    }

    bool insert(Audit audit, int catalogVersion, int& newId, std::string& err) const {
        newId = 0;
        if (!db.begin(err)) return false;
        QueryResult res;
        if (!upsertCompany(audit.inn, audit.companyName, err) ||
            !db.exec("INSERT INTO audits (catalog_version, status, is_archived, company_inn, start_date, end_date, auditor, comment) VALUES ($1,$2,0,$3,$4,$5,$6,$7) RETURNING id",
                     {std::to_string(catalogVersion), std::to_string(static_cast<int>(audit.status)),
                      audit.inn, audit.startDate, audit.endDate, audit.auditor, audit.comment}, res, err) ||
            res.rows() == 0) {
            db.rollback();
            if (err.empty()) err = "Ошибка: база данных не подтвердила создание аудита.";
            return false;
        }
        int createdId = res.integer(0, 0);
        if (!writeAnswers(createdId, audit, err) || !db.commit(err)) { db.rollback(); return false; }
        newId = createdId;
        return true;
    }

    bool update(const Audit& audit, std::string& err) const {
        if (!db.begin(err)) return false;
        QueryResult res;
        if (!upsertCompany(audit.inn, audit.companyName, err) ||
            !db.exec("UPDATE audits SET catalog_version=$1, status=$2, company_inn=$3, start_date=$4, end_date=$5, auditor=$6, comment=$7 WHERE id=$8",
                     {std::to_string(audit.catalogVersion), std::to_string(static_cast<int>(audit.status)),
                      audit.inn, audit.startDate, audit.endDate, audit.auditor, audit.comment, std::to_string(audit.id)}, res, err) ||
            !db.exec("DELETE FROM audit_answers WHERE audit_id = $1", {std::to_string(audit.id)}, res, err) ||
            !writeAnswers(audit.id, audit, err) || !db.commit(err)) {
            db.rollback();
            return false;
        }
        return true;
    }

    bool updateMetadata(const Audit& audit, std::string& err) const {
        if (!db.begin(err)) return false;
        QueryResult res;
        if (!upsertCompany(audit.inn, audit.companyName, err) ||
            !db.exec("UPDATE audits SET status=$1, company_inn=$2, end_date=$3, auditor=$4, comment=$5 WHERE id=$6",
                     {std::to_string(static_cast<int>(audit.status)), audit.inn, audit.endDate,
                      audit.auditor, audit.comment, std::to_string(audit.id)}, res, err) ||
            !db.commit(err)) {
            db.rollback();
            return false;
        }
        return true;
    }

    bool remove(int id, size_t& remaining, std::string& err) const {
        QueryResult res, cnt;
        if (!db.exec("DELETE FROM audits WHERE id = $1", {std::to_string(id)}, res, err) ||
            !db.select(Query::AuditsCount, {}, cnt, err)) return false;
        remaining = cnt.rows() > 0 ? cnt.integer(0, 0) : 0;
        return true;
    }

    bool removeBatch(const std::vector<int>& ids, std::string& err) const {
        QueryResult res;
        for (int id : ids) {
            if (!db.exec("DELETE FROM audits WHERE id = $1", {std::to_string(id)}, res, err)) return false;
        }
        return true;
    }

    bool archiveBatch(const std::vector<int>& ids, std::string& err) const {
        QueryResult res;
        for (int id : ids) {
            if (!db.exec("UPDATE audits SET is_archived = 1 WHERE id = $1", {std::to_string(id)}, res, err)) return false;
        }
        return true;
    }

    bool saveScan(int auditId, const ScanResult& scan, std::string& err) const {
        if (!db.begin(err)) return false;
        QueryResult res;
        if (!db.exec("INSERT INTO server_scans (audit_id, scanned_at, target_host, connection_mode, os_info, summary_text) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
                     {std::to_string(auditId), scan.scannedAt, scan.targetHost, scan.connectionMode, scan.osInfo, scan.protocolSummary}, res, err) ||
            res.rows() == 0) {
            db.rollback();
            return false;
        }
        int scanId = res.integer(0, 0);
        for (const auto& p : scan.ports) {
            if (!p.isOpen) {
                break;
            }
            QueryResult portRes;
            if (!db.exec("INSERT INTO server_scan_ports (scan_id, port) VALUES ($1,$2)",
                         {std::to_string(scanId), std::to_string(p.port)}, portRes, err)) {
                db.rollback();
                return false;
            }
        }
        if (!db.commit(err)) { db.rollback(); return false; }
        return true;
    }

    bool latestScan(int auditId, SavedScan& scan, bool& found, std::string& err) const {
        found = false;
        scan = SavedScan();
        QueryResult res;
        if (!db.select(Query::ServerScanLatest, {std::to_string(auditId)}, res, err)) return false;
        if (res.rows() == 0) return true;
        scan.scannedAt = res.str(0, 0);
        scan.targetHost = res.str(0, 1);
        scan.connectionMode = res.str(0, 2);
        scan.osInfo = res.str(0, 3);
        scan.openPorts = Validator::trim(res.str(0, 4));
        if (scan.openPorts.empty()) {
            scan.openPorts = "открытых портов не найдено";
        }
        scan.summaryText = res.str(0, 5);
        found = true;
        return true;
    }

private:
    Database& db;

    bool upsertCompany(const std::string& inn, const std::string& name, std::string& err) const {
        QueryResult existing;
        if (db.select(Query::CompanyByInn, {inn}, existing, err) && existing.rows() > 0) {
            std::string existingName = existing.str(0, 0);
            if (existingName != name) {
                QueryResult doneCnt;
                if (!db.select(Query::CompletedAuditsByInnCount, {inn}, doneCnt, err)) return false;
                if (doneCnt.rows() > 0 && doneCnt.integer(0, 0) > 0) {
                    err = "Ошибка: ИНН " + inn + " закреплён за организацией «" + existingName + "» с завершёнными аудитами. Укажите это название.";
                    return false;
                }
            }
        }
        QueryResult res;
        return db.exec("INSERT INTO companies (inn, name) VALUES ($1,$2) ON CONFLICT (inn) DO UPDATE SET name = EXCLUDED.name",
                       {inn, name}, res, err);
    }

    bool writeAnswers(int auditId, const Audit& audit, std::string& err) const {
        std::string idStr = std::to_string(auditId);
        QueryResult res;
        for (int slot = 0; slot < static_cast<int>(maxControls); ++slot) {
            Answer ans = audit.answer(slot);
            if (ans == Answer::Unanswered) continue;
            if (!db.exec("INSERT INTO audit_answers (audit_id, control_slot_id, answer_value) VALUES ($1,$2,$3)",
                         {idStr, std::to_string(slot), std::to_string(static_cast<int>(ans))}, res, err)) return false;
        }
        return true;
    }

    bool loadQuery(Query query, const std::vector<std::string>& params, std::vector<Audit>& list, std::string& err) const {
        list.clear();
        QueryResult res;
        if (!db.select(query, params, res, err)) return false;
        list.reserve(res.rows());
        for (int r = 0; r < res.rows(); ++r) list.push_back(parseRow(res, r));
        return attachAnswers(list, err);
    }
};

class Selections {
public:
    Selections(Database& database, Audits& auditsStore) : db(database), audits(auditsStore) {}

    bool exists(const std::string& nameInput) const {
        std::string name = Validator::trim(nameInput), err;
        QueryResult res;
        return !name.empty() && db.select(Query::SelectionExists, {name}, res, err) && res.rows() > 0 && res.integer(0, 0) > 0;
    }

    bool listAll(std::vector<SelectionInfo>& list, std::string& err) const {
        list.clear();
        QueryResult res;
        if (!db.select(Query::SelectionsList, {}, res, err)) return false;
        for (int r = 0; r < res.rows(); ++r) list.push_back({res.str(r, 0), res.str(r, 1), res.str(r, 2)});
        return true;
    }

    bool save(const std::string& nameInput, const FilterQuery& query, const std::vector<Control>& catalog,
              size_t& matched, size_t& total, std::string& err) const {
        matched = 0;
        total = 0;
        std::string name = Validator::trim(nameInput);
        if (!Validator::safeName(name, "название выборки", err)) return false;

        QueryResult existingMeta;
        if (db.select(Query::SelectionMeta, {name}, existingMeta, err) &&
            existingMeta.rows() > 0 && existingMeta.str(0, 1) == "archive") {
            err = "Ошибка: название «" + name + "» занято архивом удалённых аудитов. Укажите другое название.";
            return false;
        }

        std::vector<Audit> all;
        if (!audits.loadAll(all, err)) return false;
        total = all.size();
        std::vector<int> matchedIds;
        for (const auto& item : all) { if (AuditLogic::matchesFilter(item, query, catalog)) matchedIds.push_back(item.id); }

        if (!db.begin(err)) return false;
        QueryResult res;
        if (!db.exec("INSERT INTO selections (name, kind, condition_text) VALUES ($1,$2,$3) ON CONFLICT (name) DO UPDATE SET kind=EXCLUDED.kind, condition_text=EXCLUDED.condition_text",
                     {name, "selection", query.text()}, res, err) ||
            !db.exec("DELETE FROM selection_items WHERE selection_name = $1", {name}, res, err)) {
            db.rollback();
            return false;
        }
        for (int id : matchedIds) {
            if (!db.exec("INSERT INTO selection_items (selection_name, audit_id) VALUES ($1,$2)", {name, std::to_string(id)}, res, err)) {
                db.rollback();
                return false;
            }
        }
        if (!db.commit(err)) { db.rollback(); return false; }
        matched = matchedIds.size();
        return true;
    }

    bool deleteByCondition(const FilterQuery& query, const std::vector<Control>& catalog,
                           bool saveToArchive, const std::string& archiveNameInput, size_t expectedCount,
                           size_t& deleted, size_t& remaining, std::string& err) const {
        deleted = 0;
        remaining = 0;
        std::string archName = Validator::trim(archiveNameInput);
        if (saveToArchive) {
            if (!Validator::safeName(archName, "название архива", err)) return false;
            if (exists(archName)) { err = "Ошибка: архив «" + archName + "» уже существует. Укажите другое название."; return false; }
        }

        std::vector<Audit> all;
        if (!audits.loadAll(all, err)) return false;
        std::vector<int> ids;
        for (const auto& item : all) { if (AuditLogic::matchesFilter(item, query, catalog)) ids.push_back(item.id); }
        if (expectedCount > 0 && ids.size() != expectedCount) {
            err = "Отменено: число подходящих аудитов изменилось. Выполните предпросмотр заново.";
            return false;
        }
        if (ids.empty()) { remaining = all.size(); return true; }

        if (!db.begin(err)) return false;
        if (saveToArchive) {
            QueryResult res;
            if (!db.exec("INSERT INTO selections (name, kind, condition_text) VALUES ($1,$2,$3)",
                         {archName, "archive", query.text()}, res, err)) {
                db.rollback();
                return false;
            }
            for (int id : ids) {
                if (!db.exec("INSERT INTO selection_items (selection_name, audit_id) VALUES ($1,$2)", {archName, std::to_string(id)}, res, err)) {
                    db.rollback();
                    return false;
                }
            }
            if (!audits.archiveBatch(ids, err) || !db.commit(err)) { db.rollback(); return false; }
        } else if (!audits.removeBatch(ids, err) || !db.commit(err)) {
            db.rollback();
            return false;
        }
        deleted = ids.size();
        remaining = all.size() - ids.size();
        return true;
    }

    bool load(const std::string& nameInput, const std::vector<Control>& catalog, std::string& kind,
              std::string& condition, std::vector<AuditSummary>& rows, std::string& err) const {
        kind.clear();
        condition.clear();
        rows.clear();
        std::string name = Validator::trim(nameInput);
        if (!Validator::safeName(name, "название выборки", err)) return false;

        QueryResult meta, items;
        if (!db.select(Query::SelectionMeta, {name}, meta, err)) return false;
        if (meta.rows() == 0) { err = "Ошибка: выборка «" + name + "» не найдена."; return false; }
        kind = meta.str(0, 1);
        condition = meta.str(0, 2);

        if (!db.select(Query::SelectionItems, {name}, items, err)) return false;
        std::vector<Audit> list;
        list.reserve(items.rows());
        for (int r = 0; r < items.rows(); ++r) list.push_back(Audits::parseRow(items, r));
        if (!audits.attachAnswers(list, err)) return false;
        for (const auto& item : list) rows.push_back(AuditLogic::summary(item, catalog));
        return true;
    }

private:
    Database& db;
    Audits& audits;
};
