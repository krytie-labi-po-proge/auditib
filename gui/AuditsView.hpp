#pragma once

#include "../app/AuditLogic.hpp"
#include "../app/Repositories.hpp"
#include "CheckViews.hpp"
#include "Ui.hpp"

#include "../third_party/imgui/imgui.h"

#include <cstring>
#include <string>
#include <vector>

class AuditsView {
public:
    static void renderList(AppState& state) {
        ImGui::Text("Список аудитов (%zu)", state.cachedAudits.size());
        ImGui::SameLine();
        if (ImGui::SmallButton("Обновить")) state.auditsDirty = true;
        ImGui::Spacing();
        if (state.cachedAudits.empty()) {
            ImGui::TextWrapped("Аудитов пока нет. Создайте первый аудит в разделе «Новый аудит».");
            return;
        }
        Widgets::auditsTable("MainAuditsTable", state.cachedAudits, state, true, true);
        Widgets::mutedText("* рейтинг ограничен: не реализовано критичное требование (важность 3)");
    }

    static void renderContinue(AppState& state) {
        ImGui::Text("Аудиты в работе");
        ImGui::Spacing();
        std::vector<AuditSummary> rows;
        for (const auto& item : state.cachedAudits) {
            if (item.audit.status == Status::InProgress) rows.push_back(item);
        }
        if (rows.empty()) {
            ImGui::TextWrapped("Незавершённых аудитов нет. Создайте новый аудит в разделе «Новый аудит».");
            return;
        }
        Widgets::auditsTable("ContinueTable", rows, state, false, false,
                             [&](const Audit& audit) { CheckView::open(state, audit); });
    }

    static void renderNew(AppState& state, Audits& audits) {
        ImGui::Text("Новый аудит");
        ImGui::Spacing();
        if (Widgets::beginForm("NewAuditForm", 320.0f)) {
            Widgets::formRow("ИНН"); ImGui::InputText("##NewInn", state.newInn, sizeof(state.newInn));
            Widgets::formRow("Название организации"); ImGui::InputText("##NewComp", state.newCompany, sizeof(state.newCompany));
            Widgets::formRow("Аудитор"); ImGui::InputText("##NewAud", state.newAuditor, sizeof(state.newAuditor));
            Widgets::formRow("Дата начала"); ImGui::InputText("##NewDate", state.newStartDate, sizeof(state.newStartDate));
            Widgets::formRow("Примечание"); ImGui::InputText("##NewComm", state.newComment, sizeof(state.newComment));
            Widgets::endForm();
        }
        ImGui::Spacing();

        if (Widgets::button("Создать аудит", 210.0f, 40.0f)) {
            std::string err, inn = Validator::trim(state.newInn), comp = Validator::trim(state.newCompany);
            std::string auditor = Validator::trim(state.newAuditor), date = Validator::trim(state.newStartDate);
            if (date.empty()) date = Validator::todayDate();
            std::string comment = Validator::trim(state.newComment);

            if (!Validator::inn(inn, err) ||
                !Validator::text(comp, 45, false, "Название организации", err) ||
                !Validator::text(auditor, 30, false, "Аудитор", err) ||
                !Validator::date(date, err) ||
                !Validator::text(comment, 60, true, "Примечание", err)) {
                state.setNotice(NoticeKind::Error, err);
            } else if (date > Validator::todayDate()) {
                state.setNotice(NoticeKind::Error, "Ошибка: дата начала аудита не может быть позже сегодняшней даты.");
            } else {
                Audit audit;
                audit.catalogVersion = state.catalogVersion;
                audit.inn = inn; audit.companyName = comp; audit.auditor = auditor; audit.startDate = date; audit.comment = comment;
                state.pendingAudit = std::move(audit);
                state.confirmCreate = true;
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Отмена", 140.0f, 40.0f)) {
            state.resetNewAuditForm(Validator::todayDate());
            state.setNotice(NoticeKind::Info, "Отменено: новый аудит не создан.");
            state.screen = Screen::AuditsList;
        }

        std::string createMsg = "Создать аудит для «" + state.pendingAudit.companyName + "» (ИНН " + state.pendingAudit.inn + ")?";
        if (Widgets::confirmModal("Подтверждение создания аудита", state.confirmCreate, createMsg, "Подтвердить")) {
            int newId = 0;
            std::string err;
            if (audits.insert(state.pendingAudit, state.catalogVersion, newId, err)) {
                state.pendingAudit.id = newId;
                state.auditsDirty = true;
                state.resetNewAuditForm(Validator::todayDate());
                state.setNotice(NoticeKind::Success, "Аудит «" + state.pendingAudit.companyName + "» создан.");
                state.confirmStartAudit = true;
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }

        std::string startMsg = "Аудит для организации «" + state.pendingAudit.companyName + "» создан. Начать заполнение оценок сейчас?";
        bool startWasOpen = state.confirmStartAudit;
        if (Widgets::confirmModal("Перейти к аудиту?", state.confirmStartAudit, startMsg, "Да, начать сейчас", "Позже")) {
            CheckView::open(state, state.pendingAudit);
        } else if (startWasOpen && !state.confirmStartAudit) {
            state.screen = Screen::AuditsList;
        }
    }

    static void renderEdit(AppState& state, Audits& audits) {
        ImGui::Text("Редактирование аудита");
        ImGui::Spacing();
        if (state.cachedAudits.empty()) { ImGui::TextWrapped("Список аудитов пуст."); return; }
        if (state.selectedEditId == 0) state.selectedEditId = state.cachedAudits[0].audit.id;

        if (Widgets::beginForm("EditSelectForm", 285.0f)) {
            Widgets::formRow("Выберите аудит");
            Widgets::auditCombo("##EditCombo", state.cachedAudits, state.selectedEditId);
            Widgets::endForm();
        }
        if (state.editLoaded && state.editAudit.id != state.selectedEditId) state.editLoaded = false;
        ImGui::Spacing();

        if (Widgets::button("Открыть для изменения", 230.0f, 40.0f)) {
            Audit audit;
            bool found = false;
            std::string err;
            if (!audits.getById(state.selectedEditId, audit, found, err) || !found) {
                state.editLoaded = false;
                state.setNotice(NoticeKind::Error, !err.empty() ? err : "Ошибка: выбранный аудит не найден.");
            } else {
                state.editAudit = audit;
                Format::copyToBuffer(state.editInn, sizeof(state.editInn), audit.inn);
                Format::copyToBuffer(state.editCompany, sizeof(state.editCompany), audit.companyName);
                Format::copyToBuffer(state.editAuditor, sizeof(state.editAuditor), audit.auditor);
                Format::copyToBuffer(state.editComment, sizeof(state.editComment), audit.comment);
                state.editLoaded = true;
                state.setNotice(NoticeKind::Info, "Открыт аудит организации «" + audit.companyName + "».");
            }
        }
        if (!state.editLoaded) return;

        ImGui::Spacing();
        bool done = (state.editAudit.status == Status::Completed);
        ImGui::TextWrapped("Организация: %s | ИНН: %s | Статус: %s",
                    state.editAudit.companyName.c_str(), state.editAudit.inn.c_str(), Format::status(state.editAudit.status).c_str());
        if (done) {
            Widgets::coloredText(Theme::warn(), "Аудит завершён: доступны только поля «Аудитор» и «Примечание». Для правки остальных данных возобновите аудит.");
        }
        ImGui::Spacing();

        if (Widgets::beginForm("EditForm", 320.0f)) {
            ImGui::BeginDisabled(done);
            Widgets::formRow("ИНН"); ImGui::InputText("##EditInn", state.editInn, sizeof(state.editInn));
            Widgets::formRow("Название организации"); ImGui::InputText("##EditComp", state.editCompany, sizeof(state.editCompany));
            ImGui::EndDisabled();
            Widgets::formRow("Аудитор"); ImGui::InputText("##EditAud", state.editAuditor, sizeof(state.editAuditor));
            Widgets::formRow("Примечание"); ImGui::InputText("##EditComm", state.editComment, sizeof(state.editComment));
            Widgets::endForm();
        }
        ImGui::Spacing();

        if (Widgets::button("Сохранить изменения", 210.0f, 40.0f)) {
            std::string err, inn = Validator::trim(state.editInn), comp = Validator::trim(state.editCompany);
            std::string auditor = Validator::trim(state.editAuditor), comment = Validator::trim(state.editComment);
            bool ok = Validator::text(auditor, 30, false, "Аудитор", err) &&
                      Validator::text(comment, 60, true, "Примечание", err) &&
                      (done || (Validator::inn(inn, err) && Validator::text(comp, 45, false, "Название организации", err)));
            if (!ok) {
                state.setNotice(NoticeKind::Error, err);
            } else {
                Audit fresh;
                bool freshFound = false;
                if (!audits.getById(state.editAudit.id, fresh, freshFound, err) || !freshFound) {
                    state.editLoaded = false;
                    state.setNotice(NoticeKind::Error, !err.empty() ? err : "Ошибка: выбранный аудит не найден.");
                } else {
                    fresh.auditor = auditor;
                    fresh.comment = comment;
                    if (fresh.status != Status::Completed) { fresh.inn = inn; fresh.companyName = comp; }
                    if (audits.updateMetadata(fresh, err)) {
                        state.invalidateAuditViews(fresh.id);
                        state.editAudit = fresh;
                        state.selectedEditId = fresh.id;
                        state.editLoaded = true;
                        state.auditsDirty = true;
                        state.setNotice(NoticeKind::Success, "Сведения об аудите обновлены.");
                    } else {
                        state.setNotice(NoticeKind::Error, err);
                    }
                }
            }
        }
        if (done) {
            ImGui::SameLine();
            if (Widgets::button("Возобновить аудит", 220.0f, 40.0f)) state.confirmResume = true;
        }

        std::string resMsg = "Возобновить аудит организации «" + state.editAudit.companyName + "»? Заключение станет недоступным до повторного завершения.";
        if (Widgets::confirmModal("Подтверждение возобновления", state.confirmResume, resMsg, "Возобновить")) {
            Audit resumed = state.editAudit;
            resumed.status = Status::InProgress;
            resumed.endDate.clear();
            std::string err;
            if (audits.updateMetadata(resumed, err)) {
                state.invalidateAuditViews(resumed.id);
                state.editAudit = resumed;
                state.selectedEditId = resumed.id;
                state.editLoaded = true;
                state.auditsDirty = true;
                state.setNotice(NoticeKind::Success, "Аудит возвращён в работу.");
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
    }

    static void renderDelete(AppState& state, Audits& audits, Selections& selections) {
        ImGui::Text("Удаление аудитов");
        ImGui::Spacing();
        float radiosW = ImGui::CalcTextSize("Удалить один выбранный аудит").x +
                        ImGui::CalcTextSize("Удалить группу аудитов по условию").x +
                        ImGui::GetFrameHeight() * 2.0f + 56.0f;
        ImGui::RadioButton("Удалить один выбранный аудит", &state.deleteMode, 0);
        if (ImGui::GetContentRegionAvail().x >= radiosW) ImGui::SameLine(0.0f, 20.0f);
        ImGui::RadioButton("Удалить группу аудитов по условию", &state.deleteMode, 1);
        ImGui::Spacing();
        if (state.deleteMode == 0) renderDeleteSingle(state, audits);
        else renderDeleteByCondition(state, audits, selections);
    }

private:
    static void renderDeleteSingle(AppState& state, Audits& audits) {
        if (state.cachedAudits.empty()) { ImGui::TextWrapped("Список аудитов пуст."); return; }
        if (state.selectedDeleteId == 0) state.selectedDeleteId = state.cachedAudits[0].audit.id;

        if (Widgets::beginForm("DelSelectForm", 285.0f)) {
            Widgets::formRow("Выберите аудит");
            Widgets::auditCombo("##DelCombo", state.cachedAudits, state.selectedDeleteId);
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Удалить выбранный аудит", 260.0f, 40.0f)) {
            bool found = false;
            std::string err;
            if (!audits.getById(state.selectedDeleteId, state.deleteTarget, found, err) || !found) {
                state.setNotice(NoticeKind::Error, !err.empty() ? err : "Ошибка: выбранный аудит не найден.");
            } else {
                state.confirmDelete = true;
            }
        }

        std::string delInfo = "Организация: " + state.deleteTarget.companyName + " | ИНН: " + state.deleteTarget.inn +
                              " | Статус: " + Format::status(state.deleteTarget.status);
        if (Widgets::confirmModal("Подтверждение удаления аудита", state.confirmDelete, delInfo,
                                  "Удалить", "Отмена", "Удалить этот аудит безвозвратно?")) {
            size_t remaining = 0;
            std::string err;
            if (audits.remove(state.deleteTarget.id, remaining, err)) {
                state.invalidateAuditViews(state.deleteTarget.id);
                state.auditsDirty = true;
                state.setNotice(NoticeKind::Success, "Аудит удалён. Осталось: " + std::to_string(remaining) + ".");
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
    }

    static void renderDeleteByCondition(AppState& state, Audits& audits, Selections& selections) {
        if (Widgets::filterBuilder(state, state.deleteQuery, state.deleteBuilder, "DelCond")) {
            state.deletePreviewReady = false;
            state.deletePreviewRows.clear();
            state.deletePreviewMatched = 0;
        }
        ImGui::Spacing();
        if (Widgets::button("Показать подходящие аудиты", 270.0f, 40.0f)) {
            if (state.deleteQuery.conditions.empty()) {
                state.setNotice(NoticeKind::Error, "Ошибка: добавьте хотя бы одно условие.");
            } else {
                std::vector<Audit> all;
                std::string err;
                if (audits.loadAll(all, err)) {
                    state.deletePreviewRows.clear();
                    state.deletePreviewMatched = 0;
                    state.deletePreviewTotal = all.size();
                    for (const auto& item : all) {
                        if (AuditLogic::matchesFilter(item, state.deleteQuery, state.catalog)) {
                            ++state.deletePreviewMatched;
                            if (state.deletePreviewRows.size() < 20) state.deletePreviewRows.push_back(AuditLogic::summary(item, state.catalog));
                        }
                    }
                    state.deletePreviewQuery = state.deleteQuery;
                    state.deletePreviewReady = true;
                    if (state.deletePreviewMatched == 0) state.setNotice(NoticeKind::Info, "Подходящих аудитов не найдено.");
                } else {
                    state.setNotice(NoticeKind::Error, err);
                }
            }
        }

        if (state.deletePreviewReady && state.deletePreviewMatched > 0) {
            ImGui::Spacing();
            ImGui::TextWrapped("Условие: %s", state.deletePreviewQuery.text().c_str());
            ImGui::Text("Будут удалены %zu из %zu аудитов:", state.deletePreviewMatched, state.deletePreviewTotal);
            Widgets::auditsTable("DelPreviewTable", state.deletePreviewRows, state, false, false, nullptr, 190.0f);
            ImGui::Spacing();
            ImGui::Checkbox("Сохранить удаляемые аудиты в архив", &state.deleteSaveArchive);
            if (state.deleteSaveArchive && Widgets::beginForm("DelArchForm", 265.0f)) {
                Widgets::formRow("Название архива");
                ImGui::InputText("##DelArch", state.deleteArchiveName, sizeof(state.deleteArchiveName));
                Widgets::endForm();
            }
            ImGui::Spacing();
            if (Widgets::button("Перейти к подтверждению удаления", 290.0f, 40.0f)) {
                std::memset(state.deleteConfirmCount, 0, sizeof(state.deleteConfirmCount));
                state.confirmBatchDelete = true;
            }
        }

        if (state.confirmBatchDelete) ImGui::OpenPopup("Подтверждение массового удаления");
        Widgets::centerModal();
        if (ImGui::BeginPopupModal("Подтверждение массового удаления", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
            ImGui::TextWrapped("Введите точное количество удаляемых аудитов (%zu):", state.deletePreviewMatched);
            if (Widgets::beginForm("ConfirmCountForm", 250.0f)) {
                Widgets::formRow("Количество аудитов");
                ImGui::InputText("##DelCount", state.deleteConfirmCount, sizeof(state.deleteConfirmCount));
                Widgets::endForm();
            }
            ImGui::Spacing();
            if (Widgets::button("Подтвердить удаление", 210.0f, 40.0f)) {
                if (Validator::trim(state.deleteConfirmCount) != std::to_string(state.deletePreviewMatched)) {
                    state.setNotice(NoticeKind::Info, "Отменено: введено неверное количество.");
                } else {
                    std::string arch = Validator::trim(state.deleteArchiveName), err;
                    if (arch.empty()) arch = "архив_удалённых";
                    size_t deleted = 0, remaining = 0;
                    if (selections.deleteByCondition(state.deletePreviewQuery, state.catalog, state.deleteSaveArchive, arch, state.deletePreviewMatched, deleted, remaining, err)) {
                        state.invalidateAuditViews(0);
                        state.auditsDirty = true;
                        state.setNotice(NoticeKind::Success, "Удалено аудитов: " + std::to_string(deleted) + ". Осталось: " + std::to_string(remaining) + ".");
                    } else {
                        state.setNotice(NoticeKind::Error, err);
                    }
                }
                state.confirmBatchDelete = false;
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
            if (Widgets::button("Отмена", 140.0f, 40.0f)) { state.confirmBatchDelete = false; ImGui::CloseCurrentPopup(); }
            ImGui::EndPopup();
        }
    }
};

class QueryView {
public:
    static void renderSearchInn(AppState& state, Audits& audits) {
        ImGui::Text("Поиск по ИНН");
        ImGui::Spacing();
        bool enter = false;
        if (Widgets::beginForm("SearchInnForm", 310.0f)) {
            Widgets::formRow("ИНН");
            enter = ImGui::InputText("##SearchInn", state.searchInnInput, sizeof(state.searchInnInput), ImGuiInputTextFlags_EnterReturnsTrue);
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Найти", 160.0f, 40.0f) || enter) {
            std::string inn = Validator::trim(state.searchInnInput), err;
            Format::copyToBuffer(state.searchInnInput, sizeof(state.searchInnInput), inn);
            std::vector<Audit> found;
            if (audits.findByInn(inn, found, err)) {
                state.searchResults.clear();
                for (const auto& item : found) state.searchResults.push_back(AuditLogic::summary(item, state.catalog));
                state.searchDone = true;
                state.setNotice(state.searchResults.empty() ? NoticeKind::Info : NoticeKind::Success,
                                state.searchResults.empty() ? "Аудитов по этому ИНН не найдено." : "Найдено аудитов: " + std::to_string(state.searchResults.size()) + ".");
            } else {
                state.searchDone = false;
                state.setNotice(NoticeKind::Error, err);
            }
        }
        if (state.searchDone && !state.searchResults.empty()) {
            ImGui::Spacing();
            Widgets::auditsTable("SearchTable", state.searchResults, state, true, true);
        }
    }

    static void renderSort(AppState& state, Audits& audits) {
        ImGui::Text("Сортировка");
        ImGui::Spacing();
        static const char* fields[] = {"ИНН организации", "Название организации", "Дата начала", "Статус аудита", "Общий индекс (%)", "Итоговый рейтинг"};
        static const char* dirs[] = {"По возрастанию", "По убыванию"};
        if (Widgets::beginForm("SortForm", 285.0f)) {
            Widgets::formRow("Сортировать по полю"); ImGui::Combo("##SortF", &state.sortFieldIdx, fields, 6);
            Widgets::formRow("Порядок сортировки"); ImGui::Combo("##SortD", &state.sortDirIdx, dirs, 2);
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Применить сортировку", 220.0f, 40.0f)) {
            std::vector<Audit> all;
            std::string err;
            if (audits.loadAll(all, err)) {
                state.sortedResults.clear();
                for (const auto& item : all) state.sortedResults.push_back(AuditLogic::summary(item, state.catalog));
                AuditLogic::sortSummaries(state.sortedResults, static_cast<SortField>(state.sortFieldIdx),
                                          static_cast<SortDir>(state.sortDirIdx));
                state.sortDone = true;
                state.setNotice(NoticeKind::Success, "Сортировка выполнена.");
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
        if (state.sortDone) {
            ImGui::Spacing();
            Widgets::auditsTable("SortTable", state.sortedResults, state, true, true);
            Widgets::mutedText("Незавершённые аудиты при сортировке по индексу и рейтингу выводятся в конце.");
        }
    }

    static void renderFilter(AppState& state, Audits& audits) {
        ImGui::Text("Фильтрация");
        ImGui::Spacing();
        Widgets::filterBuilder(state, state.filterQuery, state.filterBuilder, "FilterBld");
        ImGui::Spacing();
        if (Widgets::button("Показать результаты", 210.0f, 40.0f)) {
            if (state.filterQuery.conditions.empty()) {
                state.setNotice(NoticeKind::Error, "Ошибка: добавьте хотя бы одно условие фильтрации.");
            } else {
                std::vector<Audit> all;
                std::string err;
                if (audits.loadAll(all, err)) {
                    state.filterTotal = all.size();
                    state.filterResults.clear();
                    for (const auto& item : all) {
                        if (AuditLogic::matchesFilter(item, state.filterQuery, state.catalog)) {
                            state.filterResults.push_back(AuditLogic::summary(item, state.catalog));
                        }
                    }
                    state.filterDone = true;
                    state.setNotice(NoticeKind::Success, "Найдено " + std::to_string(state.filterResults.size()) + " из " + std::to_string(state.filterTotal) + " аудитов.");
                } else {
                    state.setNotice(NoticeKind::Error, err);
                }
            }
        }
        if (state.filterDone) {
            ImGui::Spacing();
            ImGui::Text("Найдено %zu из %zu аудитов:", state.filterResults.size(), state.filterTotal);
            if (!state.filterResults.empty()) Widgets::auditsTable("FilterTable", state.filterResults, state, true, true);
        }
    }

    static void renderSaveSelection(AppState& state, Selections& selections) {
        ImGui::Text("Новая выборка");
        ImGui::Spacing();
        Widgets::filterBuilder(state, state.selectionQuery, state.selectionBuilder, "SelBld");
        ImGui::Spacing();
        if (Widgets::beginForm("SelOutForm", 285.0f)) {
            Widgets::formRow("Название выборки");
            ImGui::InputText("##SelName", state.selectionOutName, sizeof(state.selectionOutName));
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Сохранить выборку", 210.0f, 40.0f)) {
            std::string name = Validator::trim(state.selectionOutName), err;
            if (name.empty()) name = "выборка_основная";
            Format::copyToBuffer(state.selectionOutName, sizeof(state.selectionOutName), name);
            if (state.selectionQuery.conditions.empty()) state.setNotice(NoticeKind::Error, "Ошибка: добавьте хотя бы одно условие отбора.");
            else if (!Validator::safeName(name, "название выборки", err)) state.setNotice(NoticeKind::Error, err);
            else state.confirmSaveSelection = true;
        }

        std::string selMsg = "Условие: " + state.selectionQuery.text() + "\nСохранить выборку «" + std::string(state.selectionOutName) + "»?";
        if (Widgets::confirmModal("Подтверждение сохранения выборки", state.confirmSaveSelection, selMsg, "Сохранить")) {
            size_t matched = 0, total = 0;
            std::string err;
            if (selections.save(state.selectionOutName, state.selectionQuery, state.catalog, matched, total, err)) {
                Format::copyToBuffer(state.viewSelectionName, sizeof(state.viewSelectionName), state.selectionOutName);
                selections.listAll(state.savedSelections, err);
                state.setNotice(NoticeKind::Success, "В выборку включено " + std::to_string(matched) + " из " + std::to_string(total) + " аудитов.");
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
    }

    static void renderViewSelection(AppState& state, Selections& selections) {
        ImGui::Text("Сохранённые выборки и архивы");
        ImGui::Spacing();
        if (Widgets::beginForm("ViewSelForm", 285.0f)) {
            if (!state.savedSelections.empty()) {
                std::string prev = "Выберите сохранённую выборку...";
                for (const auto& info : state.savedSelections) {
                    if (info.name == std::string(state.viewSelectionName)) {
                        prev = info.name + " (" + Format::selectionKind(info.kind) + ")";
                        break;
                    }
                }
                Widgets::formRow("Сохранённые выборки");
                if (ImGui::BeginCombo("##SavedSel", prev.c_str())) {
                    for (size_t i = 0; i < state.savedSelections.size(); ++i) {
                        const auto& info = state.savedSelections[i];
                        ImGui::PushID(static_cast<int>(i));
                        std::string lbl = info.name + " (" + Format::selectionKind(info.kind) + ")";
                        if (ImGui::Selectable(lbl.c_str(), info.name == std::string(state.viewSelectionName))) {
                            Format::copyToBuffer(state.viewSelectionName, sizeof(state.viewSelectionName), info.name);
                        }
                        ImGui::PopID();
                    }
                    ImGui::EndCombo();
                }
            }
            Widgets::formRow("Название выборки");
            ImGui::InputText("##ViewSelName", state.viewSelectionName, sizeof(state.viewSelectionName));
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Открыть выборку", 190.0f, 40.0f)) {
            std::string kind, err;
            if (selections.load(state.viewSelectionName, state.catalog, kind, state.viewSelectionCondition, state.viewSelectionRows, err)) {
                state.viewSelectionLoaded = true;
                state.viewSelectionLoadedName = Validator::trim(state.viewSelectionName);
                state.viewSelectionIsArchive = (kind == "archive");
                state.setNotice(NoticeKind::Success, "Загружено аудитов: " + std::to_string(state.viewSelectionRows.size()) + ".");
            } else {
                state.viewSelectionLoaded = false;
                state.setNotice(NoticeKind::Error, err);
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Обновить список", 180.0f, 40.0f)) { std::string err; selections.listAll(state.savedSelections, err); }

        if (state.viewSelectionLoaded) {
            ImGui::Spacing();
            ImGui::TextWrapped("%s: «%s» (аудитов: %zu)", state.viewSelectionIsArchive ? "Архив" : "Выборка",
                        state.viewSelectionLoadedName.c_str(), state.viewSelectionRows.size());
            ImGui::TextWrapped("Условие: %s", state.viewSelectionCondition.c_str());
            if (!state.viewSelectionRows.empty()) {
                Widgets::auditsTable("ViewSelTable", state.viewSelectionRows, state, true, true, nullptr, 0.0f, state.viewSelectionIsArchive);
            }
        }
    }
};

