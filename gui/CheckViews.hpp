#pragma once

#include "../app/AuditLogic.hpp"
#include "../app/Repositories.hpp"
#include "../app/ServerScanner.hpp"
#include "Ui.hpp"

#include "../third_party/imgui/imgui.h"

#include <cstring>
#include <string>
#include <vector>

class CheckView {
public:
    static void open(AppState& state, const Audit& audit) {
        state.checkAudit = audit;
        state.checkSlots.clear();
        for (const Control* c : AuditLogic::applicableControls(audit, state.catalog)) {
            state.checkSlots.push_back(c->slotId);
        }
        state.checkActive = !state.checkSlots.empty();
        state.checkDomainFilter = 0;
        state.checkOnlyUnanswered = false;
        state.checkIndex = 0;
        for (size_t i = 0; i < state.checkSlots.size(); ++i) {
            if (audit.answer(state.checkSlots[i]) == Answer::Unanswered) { state.checkIndex = i; break; }
        }
        syncSelected(state);
        state.screen = Screen::AuditCheck;
    }

    static void render(AppState& state, Audits& audits) {
        if (!state.checkActive || state.checkSlots.empty()) {
            ImGui::TextWrapped("Нет выбранного аудита. Откройте раздел «Продолжить аудит».");
            return;
        }

        size_t checked = 0, total = 0;
        AuditLogic::countProgress(state.checkAudit, state.catalog, checked, total);

        ImGui::TextWrapped("Аудит: %s, ИНН %s", state.checkAudit.companyName.c_str(), state.checkAudit.inn.c_str());
        ImGui::TextDisabled("Проверено: %zu из %zu", checked, total);
        ImGui::ProgressBar(total > 0 ? static_cast<float>(checked) / static_cast<float>(total) : 0.0f, ImVec2(-1.0f, 20.0f));
        ImGui::Spacing();

        float availX = ImGui::GetContentRegionAvail().x;
        float cbW = ImGui::CalcTextSize("Только непроверенные").x + ImGui::GetFrameHeight() + 24.0f;
        float comboW = availX > cbW + 260.0f ? (availX - cbW - 20.0f < 340.0f ? availX - cbW - 20.0f : 340.0f) : availX;
        ImGui::SetNextItemWidth(comboW);
        Widgets::domainCombo("##CheckDomFilter", state.checkDomainFilter, true);
        if (availX > cbW + 260.0f) ImGui::SameLine(0.0f, 16.0f);
        ImGui::Checkbox("Только непроверенные", &state.checkOnlyUnanswered);
        ImGui::Spacing();

        std::vector<size_t> visible;
        for (size_t i = 0; i < state.checkSlots.size(); ++i) {
            const Control* ctrl = Catalog::findBySlot(state.catalog, state.checkSlots[i]);
            if (ctrl == nullptr) continue;
            if (state.checkDomainFilter != 0 && ctrl->domainId != state.checkDomainFilter) continue;
            if (state.checkOnlyUnanswered && state.checkAudit.answer(ctrl->slotId) != Answer::Unanswered) continue;
            visible.push_back(i);
        }

        if (!visible.empty()) {
            bool selVisible = false;
            for (size_t idx : visible) { if (idx == state.checkIndex) { selVisible = true; break; } }
            if (!selVisible) { state.checkIndex = visible[0]; syncSelected(state); }
        }

        const Control* selCtrl = (!visible.empty() && state.checkIndex < state.checkSlots.size())
            ? Catalog::findBySlot(state.catalog, state.checkSlots[state.checkIndex]) : nullptr;
        float detailHeight = (selCtrl != nullptr && selCtrl->isMeasurable) ? 205.0f : 145.0f;
        float height = Widgets::tableHeight(detailHeight + 68.0f, 180.0f);

        const ImGuiStyle& st = ImGui::GetStyle();
        float wCode = Widgets::colWidthMax("Код", "8.12*");
        float wWeight = Widgets::colWidth("Важн.");
        auto btnW = [](const char* lbl) { return ImGui::CalcTextSize(lbl).x + 18.0f; };
        float wFiveBtns = btnW("Нет") + btnW("Част.") + btnW("Да") + btnW("Без док.") + btnW("Н/П") +
                          6.0f * 4.0f + st.CellPadding.x * 2.0f + 8.0f;
        float wMeasRow = btnW("Ввести") + btnW("Н/П") + ImGui::CalcTextSize("частично, без документов").x +
                         16.0f + st.CellPadding.x * 2.0f + 8.0f;
        float wActions = wFiveBtns > wMeasRow ? wFiveBtns : wMeasRow;
        float wReq = ImGui::GetContentRegionAvail().x - (wCode + wWeight + wActions) - st.ScrollbarSize - 4.0f;
        if (wReq < 240.0f) wReq = 240.0f;

        ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable;
        if (ImGui::BeginTable("AuditCheckTable", 4, flags, ImVec2(0.0f, height))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Код", ImGuiTableColumnFlags_WidthFixed, wCode);
            ImGui::TableSetupColumn("Требование", ImGuiTableColumnFlags_WidthFixed, wReq);
            ImGui::TableSetupColumn("Важн.", ImGuiTableColumnFlags_WidthFixed, wWeight);
            ImGui::TableSetupColumn("Оценка", ImGuiTableColumnFlags_WidthFixed, wActions);
            ImGui::TableHeadersRow();

            float rowBtnH = ImGui::GetFrameHeight();
            for (size_t idx : visible) {
                const Control* ctrl = Catalog::findBySlot(state.catalog, state.checkSlots[idx]);
                if (ctrl == nullptr) continue;
                Answer cur = state.checkAudit.answer(ctrl->slotId);
                bool isSel = (idx == state.checkIndex);

                ImGui::TableNextRow();
                ImGui::PushID(ctrl->slotId);
                ImGui::TableNextColumn();
                ImGui::Text("%s%s", ctrl->code().c_str(), ctrl->isCustom ? "*" : "");

                ImGui::TableNextColumn();
                if (ImGui::Selectable(ctrl->name.c_str(), isSel)) {
                    if (state.checkIndex != idx) { state.checkIndex = idx; syncSelected(state); }
                }

                ImGui::TableNextColumn();
                ImGui::Text("%d", ctrl->weight);

                ImGui::TableNextColumn();
                auto answerBtn = [&](const char* lbl, Answer val) {
                    bool active = (cur == val);
                    if (active) {
                        ImGui::PushStyleColor(ImGuiCol_Button, Theme::activeButton());
                        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, Theme::activeButtonHover());
                        ImGui::PushStyleColor(ImGuiCol_ButtonActive, Theme::activeButton());
                        ImGui::PushStyleColor(ImGuiCol_Text, Theme::activeButtonText());
                    }
                    bool clicked = ImGui::Button(lbl, ImVec2(ImGui::CalcTextSize(lbl).x + 18.0f, rowBtnH));
                    if (active) ImGui::PopStyleColor(4);
                    if (clicked) {
                        if (state.checkIndex != idx) { state.checkIndex = idx; syncSelected(state); }
                        saveAnswer(state, audits, ctrl->slotId, val);
                    }
                };

                if (ctrl->isMeasurable) {
                    if (ImGui::Button("Ввести", ImVec2(ImGui::CalcTextSize("Ввести").x + 18.0f, rowBtnH))) {
                        if (state.checkIndex != idx) { state.checkIndex = idx; syncSelected(state); }
                    }
                    ImGui::SameLine(0.0f, 6.0f);
                    answerBtn("Н/П", Answer::NotApplicable);
                    ImGui::SameLine(0.0f, 10.0f);
                    ImGui::TextDisabled("%s", Format::answer(cur).c_str());
                } else {
                    answerBtn("Нет", Answer::No);
                    ImGui::SameLine(0.0f, 6.0f);
                    answerBtn("Част.", Answer::Partial);
                    ImGui::SameLine(0.0f, 6.0f);
                    answerBtn("Да", Answer::Yes);
                    ImGui::SameLine(0.0f, 6.0f);
                    answerBtn("Без док.", Answer::YesNoProof);
                    ImGui::SameLine(0.0f, 6.0f);
                    answerBtn("Н/П", Answer::NotApplicable);
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }

        ImGui::Spacing();
        renderDetails(state, audits, !visible.empty(), detailHeight);
        ImGui::Spacing();

        if (Widgets::button("К списку", 150.0f, 40.0f)) {
            state.setNotice(NoticeKind::Success, "Прогресс аудита сохранён.");
            state.screen = Screen::AuditsList;
        }
        ImGui::SameLine();
        if (Widgets::button("Техпроверка сервера", 230.0f, 40.0f)) {
            state.selectedServerAuditId = state.checkAudit.id;
            state.screen = Screen::ServerCheck;
        }
        ImGui::SameLine();
        if (Widgets::button("Завершить аудит", 200.0f, 40.0f)) {
            if (checked < total) {
                state.setNotice(NoticeKind::Error, "Ошибка: осталось проверить " + std::to_string(total - checked) + " из " + std::to_string(total) + " требований.");
            } else if (AuditLogic::countScored(state.checkAudit, state.catalog) == 0) {
                state.setNotice(NoticeKind::Error, "Ошибка: нельзя завершить аудит, если все требования отмечены как «не используется».");
            } else {
                state.confirmFinish = true;
            }
        }

        std::string finMsg = "Все применимые требования проверены (" + std::to_string(checked) + " из " + std::to_string(total) +
                             "). Завершить аудит организации «" + state.checkAudit.companyName + "»?";
        if (Widgets::confirmModal("Подтверждение завершения аудита", state.confirmFinish, finMsg, "Завершить")) {
            Audit finished = state.checkAudit;
            finished.status = Status::Completed;
            finished.endDate = Validator::todayDate();
            if (!finished.startDate.empty() && finished.endDate < finished.startDate) finished.endDate = finished.startDate;
            std::string err;
            if (audits.update(finished, err)) {
                state.invalidateAuditViews(finished.id);
                state.auditsDirty = true;
                state.selectedReportId = finished.id;
                state.setNotice(NoticeKind::Success, "Аудит «" + finished.companyName + "» завершён.");
                state.screen = Screen::AuditsList;
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
    }

private:
    static void renderDetails(AppState& state, Audits& audits, bool hasSelection, float height) {
        ImGui::BeginChild("CtrlDetails", ImVec2(0.0f, height), true);
        if (!hasSelection) {
            ImGui::TextDisabled("Нет требований по выбранному фильтру.");
        } else if (state.checkIndex < state.checkSlots.size()) {
            const Control* ctrl = Catalog::findBySlot(state.catalog, state.checkSlots[state.checkIndex]);
            if (ctrl != nullptr) {
                Answer cur = state.checkAudit.answer(ctrl->slotId);
                ImGui::TextWrapped("Раздел %d (%s) | %s %s", ctrl->domainId, Format::domainName(ctrl->domainId).c_str(),
                                   ctrl->code().c_str(), ctrl->name.c_str());
                ImGui::TextWrapped("Как проверить: %s", ctrl->howToCheck.c_str());
                Widgets::mutedText("Источник: " + ctrl->source + " | Текущая оценка: " + Format::answer(cur));

                if (ctrl->isMeasurable) {
                    ImGui::Spacing();
                    Answer computed = AuditLogic::evaluateMeasurable(*ctrl, state.checkMeasuredInput);
                    ImGui::TextWrapped("%s (по порогам: %s):", ctrl->measurePrompt.c_str(), Format::answer(computed).c_str());
                    ImGui::SetNextItemWidth(130.0f);
                    if (ImGui::InputInt("##MeasureVal", &state.checkMeasuredInput) && state.checkMeasuredInput < 0) state.checkMeasuredInput = 0;
                    ImGui::SameLine();
                    ImGui::Checkbox("С документами", &state.checkHasProof);
                    ImGui::SameLine();
                    if (Widgets::button("Применить по порогам", 180.0f, 32.0f)) {
                        saveAnswer(state, audits, ctrl->slotId, (computed == Answer::Yes && !state.checkHasProof) ? Answer::YesNoProof : computed);
                    }
                }
            }
        }
        ImGui::EndChild();
    }

    static void syncSelected(AppState& state) {
        if (state.checkIndex >= state.checkSlots.size()) return;
        const Control* ctrl = Catalog::findBySlot(state.catalog, state.checkSlots[state.checkIndex]);
        if (ctrl == nullptr) return;
        state.checkMeasuredInput = 0;
        state.checkHasProof = (state.checkAudit.answer(ctrl->slotId) != Answer::YesNoProof);
    }

    static void saveAnswer(AppState& state, Audits& audits, int slotId, Answer ans) {
        Audit updated = state.checkAudit;
        updated.setAnswer(slotId, ans);
        std::string err;
        if (!audits.update(updated, err)) { state.setNotice(NoticeKind::Error, err); return; }

        state.checkAudit = updated;
        if (state.editLoaded && state.editAudit.id == updated.id) state.editLoaded = false;
        state.auditsDirty = true;
        state.setNotice(ans == Answer::YesNoProof ? NoticeKind::Warning : NoticeKind::Success,
                        ans == Answer::YesNoProof ? "Сохранено как «частично, без документов»." : "Оценка сохранена.");

        size_t checked = 0, total = 0;
        AuditLogic::countProgress(state.checkAudit, state.catalog, checked, total);
        if (checked == total) {
            if (AuditLogic::countScored(state.checkAudit, state.catalog) > 0) state.confirmFinish = true;
            else state.setNotice(NoticeKind::Warning, "Все требования отмечены как «не используется». Оцените хотя бы одно требование.");
        }
    }
};

class ServerView {
public:
    static void pollScan(AppState& state) {
        if (!state.scanFinished.load()) return;
        if (state.scanThread.joinable()) state.scanThread.join();
        ScanResult result;
        {
            std::lock_guard<std::mutex> lock(state.scanMutex);
            result = std::move(state.pendingScan);
        }
        state.scanFinished.store(false);
        state.scanRunning.store(false);

        if (result.success) {
            state.lastScan = std::move(result);
            state.hasScanResult = true;
            state.setNotice(NoticeKind::Success, "Проверка завершена. " + state.lastScan.protocolSummary + ".");
        } else {
            state.setNotice(NoticeKind::Error, result.errorMessage);
        }
    }

    static void render(AppState& state, Audits& audits) {
        ImGui::Text("Проверка сервера");
        ImGui::Spacing();

        bool busy = state.scanRunning.load();
        ImGui::BeginDisabled(busy);
        if (Widgets::beginForm("ServerForm", 330.0f)) {
            Widgets::formRow("Аудит для записи результатов");
            Widgets::auditCombo("##SrvAudit", state.cachedAudits, state.selectedServerAuditId, false, true, "Без привязки к аудиту");
            Widgets::formRow("Режим");
            ImGui::RadioButton("Подключение по SSH", &state.serverMode, 0);
            ImGui::RadioButton("Локальный компьютер", &state.serverMode, 1);
            Widgets::formRow(state.serverMode == 0 ? "Адрес сервера" : "Адрес для проверки портов");
            ImGui::InputText("##SrvHost", state.serverHost, sizeof(state.serverHost));
            if (state.serverMode == 0) {
                Widgets::formRow("Порт SSH");
                if (ImGui::InputInt("##SrvPort", &state.serverSshPort)) {
                    if (state.serverSshPort < 1) state.serverSshPort = 1;
                    if (state.serverSshPort > 65535) state.serverSshPort = 65535;
                }
                Widgets::formRow("Пользователь"); ImGui::InputText("##SrvUser", state.serverUser, sizeof(state.serverUser));
                Widgets::formRow("Пароль"); ImGui::InputText("##SrvPass", state.serverPassword, sizeof(state.serverPassword), ImGuiInputTextFlags_Password);
                Widgets::formRow("SSH-ключ"); ImGui::InputText("##SrvKey", state.serverKeyPath, sizeof(state.serverKeyPath));
            }
            Widgets::endForm();
        }
        ImGui::Spacing();
        if (Widgets::button(state.serverMode == 0 ? "Подключиться и проверить" : "Запустить проверку", 340.0f, 42.0f)) {
            startScan(state);
        }
        ImGui::EndDisabled();

        if (busy) {
            ImGui::SameLine();
            ImGui::AlignTextToFramePadding();
            Widgets::coloredText(Theme::warn(), "Выполняется подключение и сканирование всех портов...");
        }
        if (!state.hasScanResult) return;

        const auto& scan = state.lastScan;
        ImGui::Spacing();
        ImGui::TextWrapped("Адрес: %s | Дата: %s | Режим: %s", scan.targetHost.c_str(), scan.scannedAt.c_str(), scan.connectionMode.c_str());
        ImGui::TextWrapped("Операционная система: %s", scan.osInfo.c_str());
        ImGui::TextWrapped("Диапазон: %s | Открытые порты: %s", scan.portListSource.c_str(), scan.openPortsSummary.c_str());
        ImGui::Spacing();

        if (state.selectedServerAuditId != 0) {
            if (Widgets::button("Применить оценки к аудиту", 290.0f, 40.0f)) applyToAudit(state, audits);
            if (state.checkActive && state.checkAudit.id == state.selectedServerAuditId) {
                ImGui::SameLine();
                if (Widgets::button("Вернуться к аудиту", 220.0f, 40.0f)) state.screen = Screen::AuditCheck;
            }
        }
        ImGui::Spacing();

        if (ImGui::BeginTabBar("SrvResTabs")) {
            if (ImGui::BeginTabItem("Результаты проверки узла")) { renderChecksTable(scan); ImGui::EndTabItem(); }
            if (ImGui::BeginTabItem("Сетевые порты")) { renderPortsTable(state, scan); ImGui::EndTabItem(); }
            ImGui::EndTabBar();
        }
    }

private:
    static void startScan(AppState& state) {
        if (state.scanRunning.load()) return;
        if (state.scanThread.joinable()) state.scanThread.join();

        ScanRequest req{state.serverMode == 0, Validator::trim(state.serverHost), state.serverSshPort,
                        Validator::trim(state.serverUser), state.serverPassword, Validator::trim(state.serverKeyPath)};
        std::string err;
        if (!ServerScanner::validateHost(req.host, err) ||
            (req.useSsh && (!ServerScanner::validateUsername(req.username, err) || !ServerScanner::validateKeyPath(req.keyPath, err)))) {
            Password::wipe(req.password.data(), req.password.size());
            state.setNotice(NoticeKind::Error, err);
            return;
        }

        state.hasScanResult = false;
        state.scanCancel.store(false);
        state.scanRunning.store(true);
        state.scanFinished.store(false);
        state.setNotice(NoticeKind::Info, "Идёт проверка сервера...");
        state.scanThread = std::thread([&state, req]() mutable {
            ScanResult res;
            try { res = ServerScanner::scan(req, &state.scanCancel); }
            catch (...) { res.success = false; res.errorMessage = "Ошибка: сбой при выполнении проверки сервера."; }
            Password::wipe(req.password.data(), req.password.size());
            { std::lock_guard<std::mutex> lock(state.scanMutex); state.pendingScan = std::move(res); }
            state.scanFinished.store(true);
        });
    }

    static void applyToAudit(AppState& state, Audits& audits) {
        Audit audit;
        bool found = false;
        std::string err;
        if (!audits.getById(state.selectedServerAuditId, audit, found, err) || !found) {
            state.setNotice(NoticeKind::Error, !err.empty() ? err : "Ошибка: выбранный аудит не найден.");
            return;
        }
        if (audit.status != Status::InProgress) {
            state.setNotice(NoticeKind::Error, "Ошибка: нельзя записать оценки в завершённый аудит.");
            return;
        }
        size_t applied = 0;
        for (const auto& check : state.lastScan.checks) {
            if (const Control* ctrl = Catalog::findByCode(state.catalog, check.controlCode)) {
                if (ctrl->isActiveIn(audit.catalogVersion)) { audit.setAnswer(ctrl->slotId, check.suggestedAnswer); ++applied; }
            }
        }
        if (!audits.update(audit, err) || !audits.saveScan(audit.id, state.lastScan, err)) {
            state.setNotice(NoticeKind::Error, err);
            return;
        }
        if (state.checkActive && state.checkAudit.id == audit.id) state.checkAudit = audit;
        if (state.editLoaded && state.editAudit.id == audit.id) state.editLoaded = false;
        state.auditsDirty = true;
        state.setNotice(NoticeKind::Success, "Записано оценок: " + std::to_string(applied) + ", протокол сохранён.");
    }

    static void renderChecksTable(const ScanResult& scan) {
        const ImGuiStyle& st = ImGui::GetStyle();
        float wCode = Widgets::colWidthMax("Код", "8.12");
        float wTitle = 260.0f;
        float wEval = Widgets::colWidthMax("Оценка", "не реализовано");
        float availW = ImGui::GetContentRegionAvail().x - st.ScrollbarSize - 4.0f;
        float wFacts = (availW - (wCode + wTitle + wEval) > 260.0f) ? (availW - (wCode + wTitle + wEval)) : 260.0f;

        ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable;
        if (!ImGui::BeginTable("SrvChecks", 4, flags, ImVec2(0.0f, Widgets::tableHeight(12.0f)))) return;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Код", ImGuiTableColumnFlags_WidthFixed, wCode);
        ImGui::TableSetupColumn("Требование", ImGuiTableColumnFlags_WidthFixed, wTitle);
        ImGui::TableSetupColumn("Обнаруженные факты", ImGuiTableColumnFlags_WidthFixed, wFacts);
        ImGui::TableSetupColumn("Оценка", ImGuiTableColumnFlags_WidthFixed, wEval);
        ImGui::TableHeadersRow();
        for (const auto& item : scan.checks) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::Text("%s", item.controlCode.c_str());
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s", item.title.c_str());
            ImGui::TableNextColumn(); ImGui::TextWrapped("%s", item.details.c_str());
            ImGui::TableNextColumn(); ImGui::Text("%s", Format::answer(item.suggestedAnswer).c_str());
        }
        ImGui::EndTable();
    }

    static void renderPortsTable(AppState& state, const ScanResult& scan) {
        ImGui::Checkbox("Показать закрытые порты", &state.showClosedPorts);
        ImGui::Spacing();
        const ImGuiStyle& st = ImGui::GetStyle();
        float wPort = Widgets::colWidthMax("Порт", "65535");
        float wState = Widgets::colWidthMax("Состояние", "Открыт");
        float wRisk = Widgets::colWidthMax("Оценка риска", "Повышенный");
        float availW = ImGui::GetContentRegionAvail().x - st.ScrollbarSize - 4.0f;
        float wSvc = (availW - (wPort + wState + wRisk) > 180.0f) ? (availW - (wPort + wState + wRisk)) : 180.0f;

        size_t visibleCount = 0;
        if (state.showClosedPorts) {
            visibleCount = scan.ports.size();
        } else {
            while (visibleCount < scan.ports.size() && scan.ports[visibleCount].isOpen) ++visibleCount;
        }

        ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable;
        if (!ImGui::BeginTable("SrvPorts", 4, flags, ImVec2(0.0f, Widgets::tableHeight(12.0f)))) return;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Порт", ImGuiTableColumnFlags_WidthFixed, wPort);
        ImGui::TableSetupColumn("Служба", ImGuiTableColumnFlags_WidthFixed, wSvc);
        ImGui::TableSetupColumn("Состояние", ImGuiTableColumnFlags_WidthFixed, wState);
        ImGui::TableSetupColumn("Оценка риска", ImGuiTableColumnFlags_WidthFixed, wRisk);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(visibleCount));
        while (clipper.Step()) {
            for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                const auto& port = scan.ports[static_cast<size_t>(row)];
                ImGui::TableNextRow();
                ImGui::TableNextColumn(); ImGui::Text("%d", port.port);
                ImGui::TableNextColumn(); ImGui::Text("%s", port.serviceName.c_str());
                ImGui::TableNextColumn();
                if (port.isOpen) ImGui::Text("Открыт");
                else ImGui::TextDisabled("Закрыт");
                ImGui::TableNextColumn();
                if (!port.isOpen) ImGui::TextDisabled("Норма");
                else if (port.riskLevel == 2) ImGui::Text("Критичный");
                else if (port.riskLevel == 1) ImGui::Text("Повышенный");
                else ImGui::Text("Допустимо");
            }
        }
        ImGui::EndTable();
    }
};
