#pragma once

#include "../app/AuditLogic.hpp"
#include "../app/Repositories.hpp"
#include "Ui.hpp"

#include "../third_party/imgui/imgui.h"

#include <algorithm>
#include <string>

class ReportView {
public:
    static void render(AppState& state, Audits& audits) {
        ImGui::Text("Заключение по аудиту");
        ImGui::Spacing();

        bool hasCompleted = false;
        for (const auto& item : state.cachedAudits) {
            if (item.audit.status == Status::Completed) {
                if (state.selectedReportId == 0) state.selectedReportId = item.audit.id;
                hasCompleted = true;
            }
        }
        if (!hasCompleted) {
            ImGui::TextWrapped("Завершённых аудитов пока нет. Завершите хотя бы один аудит для формирования отчёта.");
            ImGui::Spacing();
            renderOpenFolderButton(state);
            return;
        }

        if (Widgets::beginForm("RepSelectForm", 285.0f)) {
            Widgets::formRow("Завершённый аудит");
            Widgets::auditCombo("##RepCombo", state.cachedAudits, state.selectedReportId, true, false);
            Widgets::endForm();
        }
        if (state.reportReady && state.report.audit.id != state.selectedReportId) {
            state.reportReady = false;
            state.hasReportScan = false;
        }
        ImGui::Spacing();
        if (Widgets::button("Сформировать заключение", 240.0f, 40.0f)) loadReport(state, audits);
        if (!state.reportReady) {
            float pairW = Widgets::buttonWidth("Сформировать заключение", 200.0f) +
                          Widgets::buttonWidth("Открыть папку с отчётами CSV", 240.0f) + ImGui::GetStyle().ItemSpacing.x;
            if (ImGui::GetContentRegionAvail().x >= pairW) ImGui::SameLine();
            renderOpenFolderButton(state);
            return;
        }

        const auto& rep = state.report;
        ImGui::Spacing();
        ImGui::TextWrapped("Организация: %s, ИНН %s", rep.audit.companyName.c_str(), rep.audit.inn.c_str());
        ImGui::TextWrapped("Завершён: %s, аудитор: %s", rep.audit.endDate.c_str(), rep.audit.auditor.c_str());
        ImGui::Spacing();

        if (Widgets::beginForm("CsvExportForm", 285.0f)) {
            Widgets::formRow("Имя файла отчёта");
            ImGui::InputText("##CsvName", state.reportFileName, sizeof(state.reportFileName));
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Экспорт в CSV", 210.0f, 40.0f)) {
            std::string saved, err;
            const SavedScan* scan = state.hasReportScan ? &state.reportScan : nullptr;
            if (CsvReport::save(rep, state.reportFileName, saved, err, scan)) {
                state.setNotice(NoticeKind::Success, "Отчёт сохранён: " + saved);
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
        ImGui::SameLine();
        renderOpenFolderButton(state);
        ImGui::Spacing();

        if (rep.totalWeight <= 0.0) {
            Widgets::coloredText(Theme::warn(), "Нет оцениваемых требований (все отмечены как «не используется»).");
            return;
        }

        ImGui::Text("Общий индекс соответствия: %d%%", rep.totalIndexPercent);
        ImGui::ProgressBar(static_cast<float>(rep.totalIndexPercent) / 100.0f, ImVec2(ImGui::GetContentRegionAvail().x < 360.0f ? ImGui::GetContentRegionAvail().x : 360.0f, 20.0f));
        ImGui::Text("Итоговый рейтинг: %s", Format::ratingUpper(rep.finalRating).c_str());
        if (rep.ratingCapped) {
            Widgets::coloredText(Theme::error(),
                "Рейтинг ограничен: не реализовано критичное требование " + rep.capReasonCode + ".");
        }
        ImGui::Spacing();

        renderDomainsTable(rep);

        if (state.hasReportScan) {
            ImGui::Spacing();
            ImGui::Text("Протокол технической проверки сервера (%s):", state.reportScan.scannedAt.c_str());
            ImGui::TextWrapped("Адрес: %s | Способ: %s | Система: %s", state.reportScan.targetHost.c_str(),
                               state.reportScan.connectionMode.c_str(), state.reportScan.osInfo.c_str());
            ImGui::TextWrapped("Открытые порты: %s", state.reportScan.openPorts.c_str());
            ImGui::TextWrapped("Сводка: %s", state.reportScan.summaryText.c_str());
        }

        ImGui::Spacing();
        ImGui::TextWrapped("Выявлено несоответствий: %zu (не реализовано: %zu, частично: %zu)",
                    rep.nonCompliances.size(), rep.notImplementedCount, rep.partialCount);
        if (!rep.nonCompliances.empty()) {
            ImGui::Checkbox("Показать все несоответствия", &state.showAllNonCompliances);
            size_t cnt = state.showAllNonCompliances ? rep.nonCompliances.size() : std::min<size_t>(rep.nonCompliances.size(), 3);
            ImGui::BeginChild("NonCompList", ImVec2(0.0f, Widgets::tableHeight(10.0f, 180.0f)), true);
            for (size_t i = 0; i < cnt; ++i) {
                const auto& nc = rep.nonCompliances[i];
                ImGui::TextWrapped("%zu. %s %s - %s (риск %.1f)", i + 1, nc.code.c_str(), nc.name.c_str(),
                                   Format::answer(nc.answer).c_str(), nc.riskPotential);
                ImGui::TextWrapped("   Рекомендация: %s", nc.recommendation.c_str());
                ImGui::Spacing();
            }
            ImGui::EndChild();
        }
    }

private:
    static void renderOpenFolderButton(AppState& state) {
        if (Widgets::button("Открыть папку с отчётами CSV", 310.0f, 40.0f)) {
            std::string err;
            if (!CsvReport::openFolder(err)) state.setNotice(NoticeKind::Error, err);
        }
    }

    static void renderDomainsTable(const AuditReport& rep) {
        int cols = rep.hasPreviousAudit ? 5 : 3;
        float wScored = Widgets::colWidth("Учтено");
        float wIdx = Widgets::colWidthMax("Индекс", "100%");
        float wPrev = rep.hasPreviousAudit ? Widgets::colWidth("Прошлый") : 0.0f;
        float wDelta = rep.hasPreviousAudit ? Widgets::colWidthMax("Изменение", "+100%") : 0.0f;
        float fixedSum = wScored + wIdx + wPrev + wDelta;
        float wDom = ImGui::GetContentRegionAvail().x - fixedSum - 4.0f;
        if (wDom < 220.0f) wDom = 220.0f;

        ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollX | ImGuiTableFlags_Resizable;
        if (!ImGui::BeginTable("RepDomains", cols, flags)) return;
        ImGui::TableSetupColumn("Раздел", ImGuiTableColumnFlags_WidthFixed, wDom);
        ImGui::TableSetupColumn("Учтено", ImGuiTableColumnFlags_WidthFixed, wScored);
        ImGui::TableSetupColumn("Индекс", ImGuiTableColumnFlags_WidthFixed, wIdx);
        if (rep.hasPreviousAudit) {
            ImGui::TableSetupColumn("Прошлый", ImGuiTableColumnFlags_WidthFixed, wPrev);
            ImGui::TableSetupColumn("Изменение", ImGuiTableColumnFlags_WidthFixed, wDelta);
        }
        ImGui::TableHeadersRow();

        auto renderDelta = [](int d) {
            ImGui::Text("%s%d%%", d > 0 ? "+" : "", d);
        };

        for (size_t i = 0; i < domainCount; ++i) {
            const auto& ds = rep.domains[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::Text("%zu. %s", i + 1, Format::domainName(ds.domainId).c_str());
            ImGui::TableNextColumn(); ImGui::Text("%zu", ds.scoredCount);
            ImGui::TableNextColumn();
            if (ds.totalWeight > 0.0) ImGui::Text("%d%%", ds.indexPercent);
            else ImGui::TextDisabled("-");
            if (rep.hasPreviousAudit) {
                ImGui::TableNextColumn();
                if (ds.hasPreviousIndex) ImGui::Text("%d%%", ds.previousIndexPercent);
                else ImGui::TextDisabled("-");
                ImGui::TableNextColumn();
                if (ds.hasPreviousIndex && ds.totalWeight > 0.0) renderDelta(ds.deltaPercent);
                else ImGui::TextDisabled("-");
            }
        }
        ImGui::TableNextRow();
        ImGui::TableNextColumn(); ImGui::Text("ИТОГО");
        ImGui::TableNextColumn(); ImGui::Text("%zu", rep.scoredCount);
        ImGui::TableNextColumn(); ImGui::Text("%d%%", rep.totalIndexPercent);
        if (rep.hasPreviousAudit) {
            ImGui::TableNextColumn(); ImGui::Text("%d%%", rep.previousTotalIndexPercent);
            ImGui::TableNextColumn(); renderDelta(rep.totalDeltaPercent);
        }
        ImGui::EndTable();
    }

    static void loadReport(AppState& state, Audits& audits) {
        Audit target;
        bool found = false;
        std::string err;
        if (!audits.getById(state.selectedReportId, target, found, err) || !found) {
            state.reportReady = false;
            state.setNotice(NoticeKind::Error, !err.empty() ? err : "Ошибка: выбранный аудит не найден.");
            return;
        }
        if (target.status != Status::Completed) {
            state.reportReady = false;
            state.setNotice(NoticeKind::Error, "Ошибка: аудит не завершён, заключение недоступно.");
            return;
        }
        Audit prev;
        bool hasPrev = false;
        audits.findPreviousCompleted(target, prev, hasPrev, err);
        state.report = AuditLogic::report(target, hasPrev ? &prev : nullptr, state.catalog);
        state.hasReportScan = false;
        audits.latestScan(target.id, state.reportScan, state.hasReportScan, err);
        state.reportReady = true;
        state.showAllNonCompliances = false;
        std::string rawName = target.companyName + (!target.endDate.empty() ? ("_" + target.endDate) : "");
        std::string baseName;
        std::vector<uint32_t> cps;
        if (Validator::decodeUtf8(rawName, cps)) {
            size_t bytePos = 0, count = 0;
            for (uint32_t cp : cps) {
                size_t len = cp < 0x80 ? 1 : (cp < 0x800 ? 2 : (cp < 0x10000 ? 3 : 4));
                if (count < 54 && (Validator::isLetter(cp) || (cp >= '0' && cp <= '9') || cp == '_' || cp == '-')) {
                    baseName.append(rawName, bytePos, len);
                    ++count;
                } else if (count < 54 && (cp == ' ' || cp == '.') && !baseName.empty() && baseName.back() != '_') {
                    baseName.push_back('_');
                    ++count;
                }
                bytePos += len;
            }
        }
        while (!baseName.empty() && baseName.back() == '_') baseName.pop_back();
        if (baseName.empty()) baseName = "отчёт_аудита";
        Format::copyToBuffer(state.reportFileName, sizeof(state.reportFileName), baseName);
        state.setNotice(NoticeKind::Success, "Заключение сформировано.");
    }
};

class CatalogView {
public:
    static void render(AppState& state, Catalog& catalog) {
        size_t active = 0;
        for (const auto& c : state.catalog) { if (!c.isArchived()) ++active; }
        ImGui::TextWrapped("Справочник требований (версия %d, всего: %zu, активных: %zu)", state.catalogVersion, state.catalog.size(), active);
        ImGui::Spacing();

        if (ImGui::BeginTabBar("CatalogTabs")) {
            if (ImGui::BeginTabItem("Список и описание")) { renderListTab(state); ImGui::EndTabItem(); }
            if (ImGui::BeginTabItem("Добавить требование")) { renderCreateTab(state, catalog); ImGui::EndTabItem(); }
            ImGui::EndTabBar();
        }
        renderEditModal(state, catalog);
        renderArchiveModal(state, catalog);
    }

private:
    static void renderListTab(AppState& state) {
        if (Widgets::beginForm("CatFilter", 265.0f)) {
            Widgets::formRow("Раздел справочника");
            Widgets::domainCombo("##CatDom", state.catalogDomainFilter, true);
            Widgets::endForm();
        }
        ImGui::Spacing();

        const ImGuiStyle& st = ImGui::GetStyle();
        float height = state.selectedCatalogSlot >= 0 ? Widgets::tableHeight(210.0f, 160.0f) : Widgets::tableHeight(16.0f, 220.0f);
        float wCode = Widgets::colWidthMax("Код", "8.12*");
        float wWeight = Widgets::colWidth("Важность");
        float wStatus = Widgets::colWidthMax("Статус", "архив (в.99)");
        float wActions = Widgets::smallBtnWidth("Описание") + Widgets::smallBtnWidth("Изменить") +
                         Widgets::smallBtnWidth("В архив") + st.ItemSpacing.x * 2.0f + st.CellPadding.x * 2.0f + 10.0f;
        float availW = ImGui::GetContentRegionAvail().x - st.ScrollbarSize - 4.0f;
        float wName = (availW - (wCode + wWeight + wStatus + wActions) > 220.0f)
            ? (availW - (wCode + wWeight + wStatus + wActions)) : 220.0f;

        ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable;
        if (ImGui::BeginTable("CatTable", 5, flags, ImVec2(0.0f, height))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Код", ImGuiTableColumnFlags_WidthFixed, wCode);
            ImGui::TableSetupColumn("Название требования", ImGuiTableColumnFlags_WidthFixed, wName);
            ImGui::TableSetupColumn("Важность", ImGuiTableColumnFlags_WidthFixed, wWeight);
            ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, wStatus);
            ImGui::TableSetupColumn("Действия", ImGuiTableColumnFlags_WidthFixed, wActions);
            ImGui::TableHeadersRow();

            for (const auto& c : state.catalog) {
                if (state.catalogDomainFilter != 0 && c.domainId != state.catalogDomainFilter) continue;
                ImGui::TableNextRow();
                ImGui::PushID(c.slotId);
                ImGui::TableNextColumn(); ImGui::Text("%s%s", c.code().c_str(), c.isCustom ? "*" : "");
                ImGui::TableNextColumn(); ImGui::TextWrapped("%s", c.name.c_str());
                ImGui::TableNextColumn(); ImGui::Text("%d", c.weight);
                ImGui::TableNextColumn();
                if (c.isArchived()) ImGui::TextDisabled("архив (в.%d)", c.archivedVersion);
                else ImGui::Text("активно");
                ImGui::TableNextColumn();
                if (ImGui::SmallButton("Описание")) state.selectedCatalogSlot = c.slotId;
                ImGui::SameLine();
                if (ImGui::SmallButton("Изменить")) {
                    state.setNotice(NoticeKind::Info, "");
                    state.editCtrlSlot = c.slotId;
                    state.editCtrlFieldIdx = 0;
                    Format::copyToBuffer(state.editCtrlText, sizeof(state.editCtrlText), c.name);
                    state.editControlOpen = true;
                }
                if (!c.isArchived()) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("В архив")) { state.archiveCtrlSlot = c.slotId; state.confirmArchiveControl = true; }
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }

        if (state.selectedCatalogSlot >= 0) {
            const Control* ctrl = Catalog::findBySlot(state.catalog, state.selectedCatalogSlot);
            if (ctrl == nullptr) return;
            ImGui::Spacing();
            ImGui::BeginChild("CtrlCard", ImVec2(0.0f, 0.0f), true);
            ImGui::TextWrapped("Требование %s%s: %s", ctrl->code().c_str(), ctrl->isCustom ? "*" : "", ctrl->name.c_str());
            ImGui::TextWrapped("Раздел %d: %s | Важность: %d", ctrl->domainId, Format::domainName(ctrl->domainId).c_str(), ctrl->weight);
            ImGui::Spacing();
            ImGui::TextWrapped("Как проверить: %s", ctrl->howToCheck.c_str());
            ImGui::TextWrapped("Нормативный источник: %s", ctrl->source.c_str());
            ImGui::TextWrapped("Рекомендация: %s", ctrl->recommendation.c_str());
            ImGui::EndChild();
        }
    }

    static void renderCreateTab(AppState& state, Catalog& catalog) {
        if (state.catalog.size() >= maxControls) {
            Widgets::coloredText(Theme::error(), "Достигнут предел справочника (96 требований).");
            return;
        }
        if (Widgets::beginForm("AddCtrlForm", 310.0f)) {
            Widgets::formRow("Раздел справочника"); Widgets::domainCombo("##NewDom", state.newCtrlDomain, false);
            Widgets::formRow("Название требования"); ImGui::InputText("##NewName", state.newCtrlName, sizeof(state.newCtrlName));
            Widgets::formRow("Важность"); ImGui::SliderInt("##NewW", &state.newCtrlWeight, 1, 3);
            Widgets::formRow("Как проверить"); ImGui::InputTextMultiline("##NewHow", state.newCtrlHow, sizeof(state.newCtrlHow), ImVec2(-1.0f, 68.0f));
            Widgets::formRow("Нормативный источник"); ImGui::InputText("##NewSrc", state.newCtrlSource, sizeof(state.newCtrlSource));
            Widgets::formRow("Рекомендация"); ImGui::InputTextMultiline("##NewRec", state.newCtrlRec, sizeof(state.newCtrlRec), ImVec2(-1.0f, 68.0f));
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button("Добавить требование", 220.0f, 40.0f)) {
            std::string err;
            if (!Catalog::validateNew(state.newCtrlDomain, state.newCtrlName,
                    state.newCtrlWeight, state.newCtrlHow, state.newCtrlSource, state.newCtrlRec, state.catalog, err)) {
                state.setNotice(NoticeKind::Error, err);
            } else {
                state.confirmAddControl = true;
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Очистить форму", 170.0f, 40.0f)) state.resetNewControlForm();

        std::string addMsg = "Добавить требование «" + std::string(state.newCtrlName) + "» в раздел " + std::to_string(state.newCtrlDomain) + "?";
        if (Widgets::confirmModal("Подтверждение добавления требования", state.confirmAddControl, addMsg, "Подтвердить")) {
            int newVer = 0;
            std::string code, err;
            if (catalog.add(state.newCtrlDomain, state.newCtrlName,
                    state.newCtrlWeight, state.newCtrlHow, state.newCtrlSource, state.newCtrlRec, newVer, code, err)) {
                catalog.load(state.catalog, state.catalogVersion, err);
                state.resetNewControlForm();
                state.setNotice(NoticeKind::Success, "Добавлено требование " + code + ".");
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
    }

    static void renderEditModal(AppState& state, Catalog& catalog) {
        if (state.editControlOpen) ImGui::OpenPopup("Изменение текста требования");
        Widgets::centerModal(560.0f, 760.0f);
        if (!ImGui::BeginPopupModal("Изменение текста требования", &state.editControlOpen, ImGuiWindowFlags_AlwaysAutoResize)) return;

        const Control* ctrl = Catalog::findBySlot(state.catalog, state.editCtrlSlot);
        if (ctrl == nullptr) { state.editControlOpen = false; ImGui::CloseCurrentPopup(); ImGui::EndPopup(); return; }

        static const char* fields[] = {"Название требования", "Как проверить", "Нормативный источник", "Рекомендация"};
        ImGui::Text("Требование %s", ctrl->code().c_str());
        if (Widgets::beginForm("EditCtrlForm", 250.0f)) {
            Widgets::formRow("Изменяемое поле");
            if (ImGui::Combo("##EditCtrlF", &state.editCtrlFieldIdx, fields, 4)) {
                const std::string& cur = state.editCtrlFieldIdx == 0 ? ctrl->name
                    : (state.editCtrlFieldIdx == 1 ? ctrl->howToCheck : (state.editCtrlFieldIdx == 2 ? ctrl->source : ctrl->recommendation));
                Format::copyToBuffer(state.editCtrlText, sizeof(state.editCtrlText), cur);
            }
            Widgets::formRow("Новое значение");
            ImGui::InputTextMultiline("##EditCtrlV", state.editCtrlText, sizeof(state.editCtrlText), ImVec2(-1.0f, 90.0f));
            Widgets::endForm();
        }
        if (state.noticeKind == NoticeKind::Error && !state.notice.empty()) {
            ImGui::Spacing();
            Widgets::coloredText(Theme::error(), state.notice);
        }
        ImGui::Spacing();
        if (Widgets::button("Сохранить", 160.0f, 40.0f)) {
            std::string err;
            if (catalog.editText(state.editCtrlSlot, static_cast<ControlField>(state.editCtrlFieldIdx), state.editCtrlText, err)) {
                catalog.load(state.catalog, state.catalogVersion, err);
                state.setNotice(NoticeKind::Success, "Текст требования обновлён.");
                state.editControlOpen = false;
                ImGui::CloseCurrentPopup();
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Отмена", 140.0f, 40.0f)) { state.editControlOpen = false; ImGui::CloseCurrentPopup(); }
        ImGui::EndPopup();
    }

    static void renderArchiveModal(AppState& state, Catalog& catalog) {
        const Control* ctrl = Catalog::findBySlot(state.catalog, state.archiveCtrlSlot);
        if (ctrl == nullptr) { state.confirmArchiveControl = false; return; }
        std::string code = ctrl->code();
        std::string msg = "Перенести требование " + code + " «" + ctrl->name + "» в архив?";
        if (Widgets::confirmModal("Перенос требования в архив", state.confirmArchiveControl, msg, "Перенести в архив")) {
            int newVer = 0;
            std::string err;
            if (catalog.archive(state.archiveCtrlSlot, newVer, err)) {
                catalog.load(state.catalog, state.catalogVersion, err);
                state.setNotice(NoticeKind::Success, "Требование " + code + " перенесено в архив.");
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
    }
};

