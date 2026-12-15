#pragma once

#include "../app/AuditLogic.hpp"
#include "../app/Database.hpp"
#include "../app/Models.hpp"
#include "../app/Security.hpp"

#include "../third_party/imgui/imgui.h"

#include <array>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

class Theme {
public:
    static ImVec4 text()              { return ImVec4(0.12f, 0.12f, 0.12f, 1.0f); }
    static ImVec4 success()           { return ImVec4(0.15f, 0.42f, 0.20f, 1.0f); }
    static ImVec4 warn()              { return ImVec4(0.55f, 0.34f, 0.08f, 1.0f); }
    static ImVec4 error()             { return ImVec4(0.68f, 0.15f, 0.15f, 1.0f); }
    static ImVec4 activeButton()      { return ImVec4(0.28f, 0.30f, 0.27f, 1.0f); }
    static ImVec4 activeButtonHover() { return ImVec4(0.34f, 0.36f, 0.33f, 1.0f); }
    static ImVec4 activeButtonText()  { return ImVec4(0.98f, 0.98f, 0.97f, 1.0f); }

    static void apply(float uiScale) {
        ImGui::StyleColorsLight();
        ImGuiStyle& style = ImGui::GetStyle();
        style.WindowRounding = 0.0f;
        style.FrameRounding = 0.0f;
        style.ChildRounding = 0.0f;
        style.PopupRounding = 0.0f;
        style.TabRounding = 0.0f;
        style.WindowBorderSize = 1.0f;
        style.ChildBorderSize = 1.0f;
        style.FrameBorderSize = 1.0f;
        style.WindowPadding = ImVec2(14.0f, 12.0f);
        style.FramePadding = ImVec2(10.0f, 6.0f);
        style.ItemSpacing = ImVec2(10.0f, 8.0f);
        style.CellPadding = ImVec2(8.0f, 6.0f);
        style.ScrollbarSize = 14.0f;

        ImVec4* colors = style.Colors;
        colors[ImGuiCol_Text]                  = ImVec4(0.10f, 0.10f, 0.10f, 1.00f);
        colors[ImGuiCol_TextDisabled]          = ImVec4(0.42f, 0.42f, 0.40f, 1.00f);
        colors[ImGuiCol_WindowBg]              = ImVec4(0.94f, 0.94f, 0.92f, 1.00f);
        colors[ImGuiCol_ChildBg]               = ImVec4(0.98f, 0.98f, 0.97f, 1.00f);
        colors[ImGuiCol_PopupBg]               = ImVec4(0.97f, 0.97f, 0.96f, 1.00f);
        colors[ImGuiCol_Border]                = ImVec4(0.72f, 0.72f, 0.69f, 1.00f);
        colors[ImGuiCol_BorderShadow]          = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
        colors[ImGuiCol_FrameBg]               = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);
        colors[ImGuiCol_FrameBgHovered]        = ImVec4(0.95f, 0.95f, 0.93f, 1.00f);
        colors[ImGuiCol_FrameBgActive]         = ImVec4(0.89f, 0.89f, 0.86f, 1.00f);
        colors[ImGuiCol_TitleBg]               = ImVec4(0.83f, 0.83f, 0.80f, 1.00f);
        colors[ImGuiCol_TitleBgActive]         = ImVec4(0.74f, 0.75f, 0.72f, 1.00f);
        colors[ImGuiCol_TitleBgCollapsed]      = ImVec4(0.86f, 0.86f, 0.84f, 1.00f);
        colors[ImGuiCol_MenuBarBg]             = ImVec4(0.88f, 0.88f, 0.86f, 1.00f);
        colors[ImGuiCol_ScrollbarBg]           = ImVec4(0.92f, 0.92f, 0.90f, 1.00f);
        colors[ImGuiCol_ScrollbarGrab]         = ImVec4(0.72f, 0.73f, 0.70f, 1.00f);
        colors[ImGuiCol_ScrollbarGrabHovered]  = ImVec4(0.58f, 0.59f, 0.56f, 1.00f);
        colors[ImGuiCol_ScrollbarGrabActive]   = ImVec4(0.44f, 0.45f, 0.42f, 1.00f);
        colors[ImGuiCol_CheckMark]             = ImVec4(0.24f, 0.26f, 0.23f, 1.00f);
        colors[ImGuiCol_SliderGrab]            = ImVec4(0.52f, 0.53f, 0.50f, 1.00f);
        colors[ImGuiCol_SliderGrabActive]      = ImVec4(0.36f, 0.37f, 0.35f, 1.00f);
        colors[ImGuiCol_Button]                = ImVec4(0.74f, 0.75f, 0.72f, 1.00f);
        colors[ImGuiCol_ButtonHovered]         = ImVec4(0.64f, 0.65f, 0.62f, 1.00f);
        colors[ImGuiCol_ButtonActive]          = ImVec4(0.54f, 0.55f, 0.52f, 1.00f);
        colors[ImGuiCol_Header]                = ImVec4(0.83f, 0.84f, 0.81f, 1.00f);
        colors[ImGuiCol_HeaderHovered]         = ImVec4(0.73f, 0.74f, 0.71f, 1.00f);
        colors[ImGuiCol_HeaderActive]          = ImVec4(0.64f, 0.65f, 0.62f, 1.00f);
        colors[ImGuiCol_Separator]             = ImVec4(0.74f, 0.74f, 0.71f, 1.00f);
        colors[ImGuiCol_SeparatorHovered]      = ImVec4(0.56f, 0.57f, 0.54f, 1.00f);
        colors[ImGuiCol_SeparatorActive]       = ImVec4(0.42f, 0.43f, 0.40f, 1.00f);
        colors[ImGuiCol_ResizeGrip]            = ImVec4(0.66f, 0.67f, 0.64f, 0.40f);
        colors[ImGuiCol_ResizeGripHovered]     = ImVec4(0.50f, 0.51f, 0.48f, 0.75f);
        colors[ImGuiCol_ResizeGripActive]      = ImVec4(0.36f, 0.37f, 0.34f, 0.95f);
        colors[ImGuiCol_Tab]                   = ImVec4(0.84f, 0.84f, 0.81f, 1.00f);
        colors[ImGuiCol_TabHovered]            = ImVec4(0.72f, 0.73f, 0.70f, 1.00f);
#if defined(IMGUI_VERSION_NUM) && IMGUI_VERSION_NUM >= 19090
        colors[ImGuiCol_TabSelected]               = ImVec4(0.66f, 0.67f, 0.64f, 1.00f);
        colors[ImGuiCol_TabSelectedOverline]       = ImVec4(0.42f, 0.43f, 0.40f, 1.00f);
        colors[ImGuiCol_TabDimmed]                 = ImVec4(0.87f, 0.87f, 0.85f, 1.00f);
        colors[ImGuiCol_TabDimmedSelected]         = ImVec4(0.74f, 0.75f, 0.72f, 1.00f);
        colors[ImGuiCol_TabDimmedSelectedOverline] = ImVec4(0.56f, 0.57f, 0.54f, 0.00f);
#else
        colors[ImGuiCol_TabActive]             = ImVec4(0.66f, 0.67f, 0.64f, 1.00f);
        colors[ImGuiCol_TabUnfocused]          = ImVec4(0.87f, 0.87f, 0.85f, 1.00f);
        colors[ImGuiCol_TabUnfocusedActive]    = ImVec4(0.74f, 0.75f, 0.72f, 1.00f);
#endif
        colors[ImGuiCol_PlotHistogram]         = ImVec4(0.36f, 0.38f, 0.35f, 1.00f);
        colors[ImGuiCol_PlotHistogramHovered]  = ImVec4(0.28f, 0.30f, 0.27f, 1.00f);
        colors[ImGuiCol_TextSelectedBg]        = ImVec4(0.76f, 0.77f, 0.74f, 0.65f);
        colors[ImGuiCol_DragDropTarget]        = ImVec4(0.42f, 0.43f, 0.40f, 0.90f);
#if defined(IMGUI_VERSION_NUM) && IMGUI_VERSION_NUM >= 19140
        colors[ImGuiCol_NavCursor]             = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
#else
        colors[ImGuiCol_NavHighlight]          = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
#endif
        colors[ImGuiCol_NavWindowingHighlight] = ImVec4(0.42f, 0.43f, 0.40f, 0.70f);
        colors[ImGuiCol_NavWindowingDimBg]     = ImVec4(0.18f, 0.18f, 0.17f, 0.25f);
        colors[ImGuiCol_TableHeaderBg]         = ImVec4(0.84f, 0.84f, 0.81f, 1.00f);
        colors[ImGuiCol_TableBorderStrong]     = ImVec4(0.66f, 0.66f, 0.63f, 1.00f);
        colors[ImGuiCol_TableBorderLight]      = ImVec4(0.80f, 0.80f, 0.77f, 1.00f);
        colors[ImGuiCol_TableRowBg]            = ImVec4(0.99f, 0.99f, 0.98f, 1.00f);
        colors[ImGuiCol_TableRowBgAlt]         = ImVec4(0.93f, 0.93f, 0.91f, 1.00f);
        colors[ImGuiCol_ModalWindowDimBg]      = ImVec4(0.18f, 0.18f, 0.17f, 0.35f);
        if (uiScale > 1.05f) style.ScaleAllSizes(uiScale);
    }

    static void loadFont(ImGuiIO& io, float dpiScale, float fbScale) {
        static const char* candidates[] = {
            "font.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf"
        };
        ImFontConfig cfg;
        cfg.OversampleH = 2;
        cfg.OversampleV = 2;
        cfg.PixelSnapH = true;
        float pxSize = 18.0f * (fbScale > 1.05f ? fbScale : dpiScale);
        std::error_code ec;
        for (const char* path : candidates) {
            if (std::filesystem::exists(path, ec)) {
                io.Fonts->AddFontFromFileTTF(path, pxSize, &cfg, io.Fonts->GetGlyphRangesCyrillic());
                if (fbScale > 1.05f) io.FontGlobalScale = 1.0f / fbScale;
                return;
            }
        }
        io.Fonts->AddFontDefault();
        io.FontGlobalScale = 1.25f;
    }
};

enum class Screen {
    DbConnect, SetupAuth, Login,
    AuditsList, NewAudit, ContinueAudit, EditAudit, DeleteAudit,
    ServerCheck, SearchInn, SortAudits, FilterAudits, ExportSelection, ViewSelection,
    AuditCheck, AuditReport, Catalog
};

enum class NoticeKind { Info, Success, Warning, Error };

struct FilterBuilder {
    int fieldIdx = 6, opIdx = 0, intVal = 80, domainVal = 1;
    char textVal[128]{};
};

struct AppState {
    Screen screen = Screen::DbConnect;
    bool dbConnected = false, authenticated = false, shouldQuit = false, authCorrupted = false;

    char dbHost[64] = "127.0.0.1", dbPort[16] = "5432", dbName[64] = "auditib";
    char dbUser[64] = "auditib", dbPassword[64]{};

    NoticeKind noticeKind = NoticeKind::Info;
    std::string notice;

    char setupLogin[96]{}, setupPassword[128]{}, setupPasswordRepeat[128]{}, loginUser[96]{}, loginPassword[128]{};

    std::vector<Control> catalog;
    int catalogVersion = 1;
    bool catalogLoaded = false;

    std::vector<AuditSummary> cachedAudits;
    bool auditsDirty = true;

    bool cardOpen = false, cardIsArchived = false;
    Audit cardAudit;
    std::array<DomainStat, domainCount> cardDomainStats{};

    char newInn[16]{}, newCompany[200]{}, newAuditor[140]{}, newStartDate[16]{}, newComment[260]{};
    bool confirmCreate = false, confirmStartAudit = false;
    Audit pendingAudit;

    int selectedEditId = 0;
    bool editLoaded = false, confirmResume = false;
    Audit editAudit;
    char editInn[16]{}, editCompany[200]{}, editAuditor[140]{}, editComment[260]{};

    int deleteMode = 0;
    int selectedDeleteId = 0;
    Audit deleteTarget;
    bool confirmDelete = false, deletePreviewReady = false, deleteSaveArchive = true, confirmBatchDelete = false;
    FilterQuery deleteQuery, deletePreviewQuery;
    std::vector<AuditSummary> deletePreviewRows;
    size_t deletePreviewMatched = 0, deletePreviewTotal = 0;
    char deleteArchiveName[256] = "архив_удалённых", deleteConfirmCount[16]{};

    char searchInnInput[16]{};
    bool searchDone = false;
    std::vector<AuditSummary> searchResults;

    int sortFieldIdx = 4, sortDirIdx = 1;
    bool sortDone = false;
    std::vector<AuditSummary> sortedResults;

    FilterQuery filterQuery;
    bool filterDone = false;
    size_t filterTotal = 0;
    std::vector<AuditSummary> filterResults;

    FilterQuery selectionQuery;
    char selectionOutName[256] = "выборка_основная";
    bool confirmSaveSelection = false;

    char viewSelectionName[256] = "выборка_основная";
    bool viewSelectionLoaded = false, viewSelectionIsArchive = false;
    std::string viewSelectionLoadedName, viewSelectionCondition;
    std::vector<AuditSummary> viewSelectionRows;
    std::vector<SelectionInfo> savedSelections;

    bool checkActive = false, checkOnlyUnanswered = false, checkHasProof = true, confirmFinish = false;
    Audit checkAudit;
    std::vector<int> checkSlots;
    size_t checkIndex = 0;
    int checkDomainFilter = 0, checkMeasuredInput = 0;

    int selectedReportId = 0;
    bool reportReady = false, hasReportScan = false, showAllNonCompliances = false;
    AuditReport report;
    SavedScan reportScan;
    char reportFileName[256] = "отчёт_аудита";

    int serverMode = 0, serverSshPort = 22;
    int selectedServerAuditId = 0;
    char serverHost[128] = "127.0.0.1", serverUser[64]{}, serverPassword[128]{}, serverKeyPath[256]{};
    bool hasScanResult = false, showClosedPorts = false;
    ScanResult lastScan, pendingScan;
    std::atomic<bool> scanRunning{false}, scanFinished{false}, scanCancel{false};
    std::mutex scanMutex;
    std::thread scanThread;

    int catalogDomainFilter = 0, selectedCatalogSlot = -1, newCtrlDomain = 1, newCtrlWeight = 2, editCtrlFieldIdx = 0;
    char newCtrlName[340]{}, newCtrlHow[820]{}, newCtrlSource[260]{}, newCtrlRec[820]{}, editCtrlText[820]{};
    bool confirmAddControl = false, editControlOpen = false, confirmArchiveControl = false;
    int editCtrlSlot = 0, archiveCtrlSlot = 0;

    bool exitWarningOpen = false;
    std::vector<AuditSummary> exitInProgressList;
    FilterBuilder filterBuilder, selectionBuilder, deleteBuilder;

    ~AppState() {
        scanCancel.store(true);
        if (scanThread.joinable()) scanThread.join();
        Password::wipe(serverPassword, sizeof(serverPassword));
        Password::wipe(dbPassword, sizeof(dbPassword));
        Password::wipe(loginPassword, sizeof(loginPassword));
        Password::wipe(setupPassword, sizeof(setupPassword));
        Password::wipe(setupPasswordRepeat, sizeof(setupPasswordRepeat));
    }

    void setNotice(NoticeKind kind, const std::string& msg) { noticeKind = kind; notice = msg; }

    void setDbConfig(const DbConfig& cfg) {
        Format::copyToBuffer(dbHost, sizeof(dbHost), cfg.host);
        Format::copyToBuffer(dbPort, sizeof(dbPort), cfg.port);
        Format::copyToBuffer(dbName, sizeof(dbName), cfg.dbName);
        Format::copyToBuffer(dbUser, sizeof(dbUser), cfg.user);
        Format::copyToBuffer(dbPassword, sizeof(dbPassword), cfg.password);
    }

    void closeAllModals() {
        cardOpen = confirmCreate = confirmStartAudit = confirmResume = false;
        confirmDelete = confirmBatchDelete = confirmSaveSelection = false;
        confirmFinish = confirmAddControl = editControlOpen = confirmArchiveControl = false;
        exitWarningOpen = false;
    }

    void invalidateAuditViews(int id = 0) {
        if (id == 0 || (editLoaded && editAudit.id == id)) editLoaded = false;
        if (id == 0 || selectedEditId == id) selectedEditId = 0;
        if (id == 0 || (reportReady && report.audit.id == id)) { reportReady = false; hasReportScan = false; }
        if (id == 0 || selectedReportId == id) selectedReportId = 0;
        if (id == 0 || selectedDeleteId == id) selectedDeleteId = 0;
        if (id == 0 || selectedServerAuditId == id) selectedServerAuditId = 0;
        if (id == 0 || (checkActive && checkAudit.id == id)) { checkActive = false; checkSlots.clear(); }
        if (id == 0 || (cardOpen && cardAudit.id == id)) cardOpen = false;
        searchDone = sortDone = filterDone = deletePreviewReady = viewSelectionLoaded = false;
        searchResults.clear(); sortedResults.clear(); filterResults.clear(); deletePreviewRows.clear(); viewSelectionRows.clear();
    }

    void resetNewAuditForm(const std::string& today) {
        std::memset(newInn, 0, sizeof(newInn));
        std::memset(newCompany, 0, sizeof(newCompany));
        std::memset(newAuditor, 0, sizeof(newAuditor));
        Format::copyToBuffer(newStartDate, sizeof(newStartDate), today);
        std::memset(newComment, 0, sizeof(newComment));
    }

    void resetNewControlForm() {
        newCtrlDomain = 1;
        newCtrlWeight = 2;
        std::memset(newCtrlName, 0, sizeof(newCtrlName));
        std::memset(newCtrlHow, 0, sizeof(newCtrlHow));
        std::memset(newCtrlSource, 0, sizeof(newCtrlSource));
        std::memset(newCtrlRec, 0, sizeof(newCtrlRec));
    }
};

class Widgets {
public:
    static std::string auditLabel(const Audit& audit) {
        std::string dateInfo = (audit.status == Status::Completed && !audit.endDate.empty())
            ? ("завершён " + audit.endDate) : ("начат " + audit.startDate);
        return audit.companyName + ", ИНН " + audit.inn + " (" + dateInfo + ", " + Format::status(audit.status) + ")";
    }

    static float buttonWidth(const char* label, float minWidth = 140.0f) {
        float w = ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2.0f + 16.0f;
        return w > minWidth ? w : minWidth;
    }

    static bool button(const char* label, float minWidth = 140.0f, float height = 36.0f) {
        float h = ImGui::GetFrameHeight() + 6.0f;
        if (height > h) h = height;
        return ImGui::Button(label, ImVec2(buttonWidth(label, minWidth), h));
    }

    static float colWidth(const char* sample) {
        return ImGui::CalcTextSize(sample).x + ImGui::GetStyle().CellPadding.x * 2.0f + 10.0f;
    }

    static float colWidthMax(const char* a, const char* b) {
        float wa = colWidth(a), wb = colWidth(b);
        return wa > wb ? wa : wb;
    }

    static float smallBtnWidth(const char* label) {
        return ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2.0f;
    }

    static bool beginForm(const char* tableId, float labelWidth = 260.0f) {
        if (!ImGui::BeginTable(tableId, 2, ImGuiTableFlags_SizingStretchProp)) return false;
        float maxW = ImGui::GetContentRegionAvail().x * 0.44f;
        float w = (maxW > 140.0f && labelWidth > maxW) ? maxW : labelWidth;
        ImGui::TableSetupColumn("Подпись", ImGuiTableColumnFlags_WidthFixed, w);
        ImGui::TableSetupColumn("Поле", ImGuiTableColumnFlags_WidthStretch);
        return true;
    }

    static void formRow(const char* label) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::AlignTextToFramePadding();
        ImGui::TextWrapped("%s", label);
        ImGui::TableNextColumn();
        ImGui::SetNextItemWidth(-1.0f);
    }

    static void endForm() { ImGui::EndTable(); }

    static void centerModal(float minW = 500.0f, float maxW = 820.0f) {
        const ImGuiViewport* vp = ImGui::GetMainViewport();
        float availW = vp->WorkSize.x > 120.0f ? vp->WorkSize.x - 40.0f : 480.0f;
        float availH = vp->WorkSize.y > 120.0f ? vp->WorkSize.y - 40.0f : 400.0f;
        float hiW = maxW < availW ? maxW : availW;
        float loW = minW < hiW ? minW : hiW;
        ImGui::SetNextWindowPos(vp->GetCenter(), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSizeConstraints(ImVec2(loW, 0.0f), ImVec2(hiW, availH));
    }

    static float tableHeight(float reserveBottom, float minHeight = 180.0f) {
        float avail = ImGui::GetContentRegionAvail().y - reserveBottom;
        return avail > minHeight ? avail : minHeight;
    }

    static void coloredText(const ImVec4& color, const std::string& text) {
        ImGui::PushStyleColor(ImGuiCol_Text, color);
        ImGui::TextWrapped("%s", text.c_str());
        ImGui::PopStyleColor();
    }

    static void mutedText(const std::string& text) {
        coloredText(ImGui::GetStyle().Colors[ImGuiCol_TextDisabled], text);
    }

    static bool domainCombo(const char* id, int& value, bool includeAll) {
        static const char* items[] = {
            "Все разделы", "1. Политики и организация ИБ", "2. Управление доступом",
            "3. Защита сети и периметра", "4. Рабочие станции и серверы", "5. Журналирование и мониторинг",
            "6. Резервное копирование", "7. Физическая безопасность", "8. Персонал и инциденты"
        };
        if (includeAll) return ImGui::Combo(id, &value, items, 9);
        int idx = value - 1;
        if (ImGui::Combo(id, &idx, items + 1, 8)) { value = idx + 1; return true; }
        return false;
    }

    static bool confirmModal(const char* title, bool& openFlag, const std::string& message,
                             const char* okLabel, const char* cancelLabel = "Отмена", const std::string& dangerText = "") {
        if (openFlag) ImGui::OpenPopup(title);
        centerModal();
        if (!ImGui::BeginPopupModal(title, nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return false;

        ImGui::TextWrapped("%s", message.c_str());
        if (!dangerText.empty()) coloredText(Theme::error(), dangerText);
        ImGui::Spacing();

        bool confirmed = false;
        if (button(okLabel, 160.0f, 40.0f)) { confirmed = true; openFlag = false; ImGui::CloseCurrentPopup(); }
        ImGui::SameLine();
        if (button(cancelLabel, 140.0f, 40.0f)) { openFlag = false; ImGui::CloseCurrentPopup(); }
        ImGui::EndPopup();
        return confirmed;
    }

    static void auditCombo(const char* comboId, const std::vector<AuditSummary>& audits, int& selectedId,
                           bool completedOnly = false, bool inProgressOnly = false, const char* emptyOption = nullptr) {
        std::string preview = emptyOption ? std::string(emptyOption) : std::string("Выберите аудит...");
        bool found = false;
        for (const auto& item : audits) {
            if ((completedOnly && item.audit.status != Status::Completed) ||
                (inProgressOnly && item.audit.status != Status::InProgress)) continue;
            if (item.audit.id == selectedId) { preview = auditLabel(item.audit); found = true; break; }
        }
        if (selectedId != 0 && !found) selectedId = 0;
        if (ImGui::BeginCombo(comboId, preview.c_str())) {
            if (emptyOption != nullptr && ImGui::Selectable(emptyOption, selectedId == 0)) selectedId = 0;
            for (size_t i = 0; i < audits.size(); ++i) {
                const auto& audit = audits[i].audit;
                if ((completedOnly && audit.status != Status::Completed) ||
                    (inProgressOnly && audit.status != Status::InProgress)) continue;
                ImGui::PushID(static_cast<int>(i));
                if (ImGui::Selectable(auditLabel(audit).c_str(), audit.id == selectedId)) selectedId = audit.id;
                ImGui::PopID();
            }
            ImGui::EndCombo();
        }
    }

    static void auditsTable(const char* tableId, const std::vector<AuditSummary>& rows, AppState& state,
                            bool showRating, bool allowCard, const std::function<void(const Audit&)>& onContinue = nullptr,
                            float heightPx = 0.0f, bool isArchiveView = false) {
        bool hasAction = allowCard || static_cast<bool>(onContinue);
        int cols = 6 + (showRating ? 1 : 0) + (hasAction ? 1 : 0);
        const ImGuiStyle& st = ImGui::GetStyle();
        float wInn = colWidthMax("ИНН", "5408123456");
        float wDate = colWidthMax("Дата начала", "2026-12-31");
        float wStatus = colWidthMax("Статус", "Завершён");
        float wChecked = colWidthMax("Проверено", "96 / 96");
        float wIndex = colWidthMax("Индекс", "100%");
        float wRating = showRating ? colWidthMax("Рейтинг", "приемлемый*") : 0.0f;
        float wAction = 0.0f;
        if (hasAction) {
            float btnW = onContinue ? smallBtnWidth("Продолжить") : smallBtnWidth("Подробнее");
            float hdrW = colWidth("Действие");
            wAction = (btnW + st.CellPadding.x * 2.0f + 6.0f > hdrW) ? (btnW + st.CellPadding.x * 2.0f + 6.0f) : hdrW;
        }
        float fixedSum = wInn + wDate + wStatus + wChecked + wIndex + wRating + wAction;
        float availW = ImGui::GetContentRegionAvail().x - st.ScrollbarSize - 4.0f;
        float wOrg = (availW - fixedSum > 200.0f) ? (availW - fixedSum) : 200.0f;

        ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable;
        float height = heightPx > 0.0f ? heightPx : tableHeight(36.0f, 180.0f);
        if (!ImGui::BeginTable(tableId, cols, flags, ImVec2(0.0f, height))) return;

        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("ИНН", ImGuiTableColumnFlags_WidthFixed, wInn);
        ImGui::TableSetupColumn("Организация", ImGuiTableColumnFlags_WidthFixed, wOrg);
        ImGui::TableSetupColumn("Дата начала", ImGuiTableColumnFlags_WidthFixed, wDate);
        ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, wStatus);
        ImGui::TableSetupColumn("Проверено", ImGuiTableColumnFlags_WidthFixed, wChecked);
        ImGui::TableSetupColumn("Индекс", ImGuiTableColumnFlags_WidthFixed, wIndex);
        if (showRating) ImGui::TableSetupColumn("Рейтинг", ImGuiTableColumnFlags_WidthFixed, wRating);
        if (hasAction) ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, wAction);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < rows.size(); ++i) {
            const auto& item = rows[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));
            ImGui::TableNextColumn(); ImGui::Text("%s", item.audit.inn.c_str());
            ImGui::TableNextColumn(); ImGui::Text("%s", item.audit.companyName.c_str());
            ImGui::TableNextColumn(); ImGui::Text("%s", item.audit.startDate.c_str());
            ImGui::TableNextColumn(); ImGui::Text("%s", Format::status(item.audit.status).c_str());
            ImGui::TableNextColumn(); ImGui::Text("%zu / %zu", item.checkedCount, item.applicableCount);
            ImGui::TableNextColumn();
            if (item.hasIndex) ImGui::Text("%d%%", item.indexPercent);
            else ImGui::TextDisabled("-");

            if (showRating) {
                ImGui::TableNextColumn();
                if (item.hasIndex) ImGui::Text("%s%s", Format::rating(item.rating).c_str(), item.ratingCapped ? "*" : "");
                else ImGui::TextDisabled("-");
            }
            if (hasAction) {
                ImGui::TableNextColumn();
                if (onContinue) {
                    if (ImGui::SmallButton("Продолжить")) onContinue(item.audit);
                } else if (allowCard && ImGui::SmallButton("Подробнее")) {
                    state.cardAudit = item.audit;
                    state.cardIsArchived = isArchiveView;
                    state.cardDomainStats = AuditLogic::domainStats(item.audit, state.catalog);
                    state.cardOpen = true;
                }
            }
            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    static void auditCardModal(AppState& state, const std::function<void(const Audit&)>& onStartAudit) {
        if (state.cardOpen) ImGui::OpenPopup("Сведения об аудите");
        centerModal(580.0f, 760.0f);
        if (!ImGui::BeginPopupModal("Сведения об аудите", &state.cardOpen, ImGuiWindowFlags_AlwaysAutoResize)) return;

        const auto& audit = state.cardAudit;
        size_t checked = 0, applicable = 0;
        AuditLogic::countProgress(audit, state.catalog, checked, applicable);

        ImGui::TextWrapped("Карточка аудита: %s", audit.companyName.c_str());
        ImGui::Spacing();
        if (beginForm("CardInfoTable", 265.0f)) {
            formRow("ИНН организации"); ImGui::Text("%s", audit.inn.c_str());
            formRow("Организация"); ImGui::TextWrapped("%s", audit.companyName.c_str());
            formRow("Аудитор"); ImGui::TextWrapped("%s", audit.auditor.c_str());
            formRow("Дата начала"); ImGui::Text("%s", audit.startDate.c_str());
            formRow("Дата завершения"); ImGui::Text("%s", !audit.endDate.empty() ? audit.endDate.c_str() : "-");
            formRow("Статус аудита"); ImGui::Text("%s", Format::status(audit.status).c_str());
            formRow("Требований в аудите"); ImGui::TextWrapped("%zu из %zu (версия справочника: %d)", applicable, state.catalog.size(), audit.catalogVersion);
            formRow("Примечание"); ImGui::TextWrapped("%s", !audit.comment.empty() ? audit.comment.c_str() : "-");
            endForm();
        }
        ImGui::Spacing();
        ImGui::Text("Ход аудита по разделам:");
        for (size_t d = 0; d < domainCount; ++d) {
            ImGui::TextWrapped("  %zu. %s: %zu из %zu", d + 1, Format::domainName(static_cast<int>(d + 1)).c_str(),
                        state.cardDomainStats[d].checkedCount, state.cardDomainStats[d].applicableCount);
        }
        ImGui::Text("Всего проверено: %zu из %zu.", checked, applicable);
        ImGui::Spacing();

        if (!state.cardIsArchived) {
            if (audit.status == Status::Completed) {
                if (button("Открыть заключение", 200.0f, 40.0f)) {
                    state.selectedReportId = audit.id;
                    state.reportReady = false;
                    state.cardOpen = false;
                    state.screen = Screen::AuditReport;
                    ImGui::CloseCurrentPopup();
                }
            } else if (button("Продолжить аудит", 200.0f, 40.0f)) {
                state.cardOpen = false;
                onStartAudit(audit);
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
        }
        if (button("Закрыть", 140.0f, 40.0f)) { state.cardOpen = false; ImGui::CloseCurrentPopup(); }
        ImGui::EndPopup();
    }

    static bool filterBuilder(AppState& state, FilterQuery& query, FilterBuilder& builder, const char* idPrefix) {
        bool modified = false;
        ImGui::PushID(idPrefix);
        ImGui::Text("Условия отбора:");

        if (query.conditions.empty()) {
            ImGui::TextDisabled("Условия пока не добавлены.");
        } else {
            for (size_t i = 0; i < query.conditions.size(); ++i) {
                ImGui::PushID(static_cast<int>(i));
                ImGui::BulletText("%s", query.conditions[i].text().c_str());
                ImGui::SameLine();
                if (ImGui::SmallButton("Убрать")) {
                    query.conditions.erase(query.conditions.begin() + static_cast<ptrdiff_t>(i));
                    modified = true;
                    ImGui::PopID();
                    break;
                }
                ImGui::PopID();
            }
        }

        if (query.conditions.size() < maxFilterConditions) {
            ImGui::Spacing();
            static const char* fields[] = {
                "ИНН организации", "Название организации", "Аудитор", "Дата начала", "Дата завершения",
                "Статус аудита", "Общий индекс (%)", "Итоговый рейтинг", "Индекс раздела (%)"
            };
            static const char* textOps[] = {"равно", "не равно", "содержит"};
            static const char* dateOps[] = {"равно", "не равно", "раньше", "не позже", "позже", "не раньше"};
            static const char* numOps[]  = {"равно", "не равно", "меньше", "не больше", "больше", "не меньше"};
            static const char* eqOps[]   = {"равно", "не равно"};
            static const char* statusVals[] = {"В работе", "Завершён"};
            static const char* ratingVals[] = {"критичный", "низкий", "приемлемый", "высокий"};

            FilterField field = static_cast<FilterField>(builder.fieldIdx);
            FilterOp op = FilterOp::Equal;

            if (beginForm("FilterForm", 285.0f)) {
                formRow("Поле для отбора");
                if (ImGui::Combo("##Field", &builder.fieldIdx, fields, 9)) {
                    builder.opIdx = 0; builder.intVal = 0; std::memset(builder.textVal, 0, sizeof(builder.textVal));
                    field = static_cast<FilterField>(builder.fieldIdx);
                }
                if (field == FilterField::Inn || field == FilterField::Company || field == FilterField::Auditor) {
                    if (builder.opIdx > 2) builder.opIdx = 0;
                    formRow("Условие сравнения"); ImGui::Combo("##Op", &builder.opIdx, textOps, 3);
                    op = builder.opIdx == 0 ? FilterOp::Equal : (builder.opIdx == 1 ? FilterOp::NotEqual : FilterOp::Contains);
                    formRow("Искомое значение"); ImGui::InputText("##Val", builder.textVal, sizeof(builder.textVal));
                } else if (field == FilterField::StartDate || field == FilterField::EndDate) {
                    if (builder.opIdx > 5) builder.opIdx = 0;
                    formRow("Условие сравнения"); ImGui::Combo("##Op", &builder.opIdx, dateOps, 6);
                    op = static_cast<FilterOp>(builder.opIdx);
                    formRow("Дата"); ImGui::InputText("##Val", builder.textVal, sizeof(builder.textVal));
                } else if (field == FilterField::Status || field == FilterField::Rating) {
                    bool isRating = (field == FilterField::Rating);
                    if (builder.opIdx > 1) builder.opIdx = 0;
                    if (builder.intVal < 0 || builder.intVal > (isRating ? 3 : 1)) builder.intVal = 1;
                    formRow("Условие сравнения"); ImGui::Combo("##Op", &builder.opIdx, eqOps, 2);
                    formRow(isRating ? "Значение рейтинга" : "Статус аудита");
                    ImGui::Combo("##Val", &builder.intVal, isRating ? ratingVals : statusVals, isRating ? 4 : 2);
                    op = builder.opIdx == 0 ? FilterOp::Equal : FilterOp::NotEqual;
                } else {
                    if (builder.opIdx > 5) builder.opIdx = 0;
                    if (field == FilterField::DomainIndex) { formRow("Раздел"); ImGui::SliderInt("##Dom", &builder.domainVal, 1, 8); }
                    formRow("Условие сравнения"); ImGui::Combo("##Op", &builder.opIdx, numOps, 6);
                    formRow("Значение"); ImGui::InputInt("##Val", &builder.intVal);
                    op = static_cast<FilterOp>(builder.opIdx);
                }
                endForm();
            }

            ImGui::Spacing();
            if (button("Добавить условие", 200.0f, 40.0f)) {
                std::string err;
                FilterCondition cond{field, op, "", builder.intVal, builder.domainVal};
                bool valid = true;
                if (field == FilterField::Inn || field == FilterField::Company || field == FilterField::Auditor) {
                    cond.textValue = Validator::trim(builder.textVal);
                    valid = Validator::text(cond.textValue, 60, false, "Искомое значение", err);
                } else if (field == FilterField::StartDate || field == FilterField::EndDate) {
                    cond.textValue = Validator::trim(builder.textVal);
                    valid = Validator::date(cond.textValue, err);
                } else if (field == FilterField::Rating) {
                    cond.intValue = builder.intVal + 1;
                } else if ((field == FilterField::TotalIndex || field == FilterField::DomainIndex) && (builder.intVal < 0 || builder.intVal > 100)) {
                    err = "Ошибка: значение должно быть в диапазоне от 0 до 100.";
                    valid = false;
                }
                if (valid) {
                    bool dup = false;
                    std::string ct = cond.text();
                    for (const auto& ex : query.conditions) { if (ex.text() == ct) { dup = true; break; } }
                    if (dup) state.setNotice(NoticeKind::Warning, "Такое условие уже добавлено.");
                    else { query.conditions.push_back(std::move(cond)); modified = true; state.setNotice(NoticeKind::Success, "Условие добавлено."); }
                }
                else state.setNotice(NoticeKind::Error, err);
            }
            if (!query.conditions.empty()) {
                ImGui::SameLine();
                if (button("Очистить условия", 190.0f, 40.0f)) { query.conditions.clear(); modified = true; }
            }
        } else if (!query.conditions.empty()) {
            ImGui::Spacing();
            if (button("Очистить условия", 190.0f, 40.0f)) { query.conditions.clear(); modified = true; }
        }
        ImGui::PopID();
        return modified;
    }
};

