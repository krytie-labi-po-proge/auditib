#pragma once

#include "../app/Database.hpp"
#include "AuditsView.hpp"
#include "CheckViews.hpp"
#include "ReportCatalogView.hpp"
#include "Ui.hpp"

#include <GLFW/glfw3.h>
#include "../third_party/imgui/imgui.h"
#include "../third_party/imgui/backends/imgui_impl_glfw.h"
#include "../third_party/imgui/backends/imgui_impl_opengl3.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

class AuthView {
public:
    static void renderDbConnect(AppState& state, Database& db, const std::function<bool()>& onConnected) {
        if (!beginAuthDialog("АУДИТ-ИБ - Подключение к PostgreSQL", 760.0f)) {
            ImGui::End();
            return;
        }
        ImGui::TextWrapped("Укажите параметры подключения к PostgreSQL.");
        ImGui::Spacing();

        bool enter = false;
        if (Widgets::beginForm("DbConnectForm", 260.0f)) {
            Widgets::formRow("Адрес сервера");
            ImGui::InputText("##DbHost", state.dbHost, sizeof(state.dbHost));
            Widgets::formRow("Порт подключения");
            ImGui::InputText("##DbPort", state.dbPort, sizeof(state.dbPort));
            Widgets::formRow("Название базы данных");
            ImGui::InputText("##DbName", state.dbName, sizeof(state.dbName));
            Widgets::formRow("Пользователь базы");
            ImGui::InputText("##DbUser", state.dbUser, sizeof(state.dbUser));
            Widgets::formRow("Пароль базы");
            enter = ImGui::InputText("##DbPass", state.dbPassword, sizeof(state.dbPassword),
                                     ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
            Widgets::endForm();
        }
        renderAuthStatus(state);

        if (Widgets::button("Подключиться", 210.0f, 42.0f) || enter) {
            DbConfig cfg{state.dbHost, state.dbPort, state.dbName, state.dbUser, state.dbPassword};
            std::string err;
            if (db.connect(cfg, err)) {
                state.setDbConfig(cfg);
                state.dbConnected = true;
                if (onConnected()) {
                    db.saveConfig(cfg);
                }
            } else {
                state.dbConnected = false;
                state.setNotice(NoticeKind::Error, err);
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Выход", 150.0f, 42.0f)) state.shouldQuit = true;
        ImGui::End();
    }

    static void renderSetup(AppState& state, Auth& auth) {
        if (!beginAuthDialog("АУДИТ-ИБ - Создание учётной записи", 760.0f)) { ImGui::End(); return; }
        ImGui::TextWrapped("Учётные данные ещё не созданы. Задайте имя пользователя и пароль.");
        ImGui::Spacing();

        bool enter = false;
        if (Widgets::beginForm("SetupAuthForm", 260.0f)) {
            Widgets::formRow("Имя пользователя"); ImGui::InputText("##SetupLogin", state.setupLogin, sizeof(state.setupLogin));
            Widgets::formRow("Пароль"); ImGui::InputText("##SetupPass", state.setupPassword, sizeof(state.setupPassword), ImGuiInputTextFlags_Password);
            Widgets::formRow("Повторите пароль");
            enter = ImGui::InputText("##SetupPass2", state.setupPasswordRepeat, sizeof(state.setupPasswordRepeat), ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
            Widgets::endForm();
        }
        renderAuthStatus(state);

        if (Widgets::button("Создать учётную запись", 280.0f, 42.0f) || enter) {
            std::string login = Validator::trim(state.setupLogin), err;
            if (auth.create(login, state.setupPassword, state.setupPasswordRepeat, err)) {
                Password::wipe(state.setupPassword, sizeof(state.setupPassword));
                Password::wipe(state.setupPasswordRepeat, sizeof(state.setupPasswordRepeat));
                Format::copyToBuffer(state.loginUser, sizeof(state.loginUser), login);
                std::memset(state.setupLogin, 0, sizeof(state.setupLogin));
                state.setNotice(NoticeKind::Success, "Учётная запись создана. Выполните вход.");
                state.screen = Screen::Login;
            } else {
                state.setNotice(NoticeKind::Error, err);
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Выход", 150.0f, 42.0f)) state.shouldQuit = true;
        ImGui::End();
    }

    static void renderLogin(AppState& state, Auth& auth, const std::function<void()>& onLoginSuccess) {
        if (!beginAuthDialog("АУДИТ-ИБ - Вход в программу", 740.0f)) { ImGui::End(); return; }
        ImGui::TextWrapped("Система аудита информационной безопасности компании");
        ImGui::Spacing();

        if (state.authCorrupted || auth.isLocked()) {
            Widgets::coloredText(Theme::error(),
                state.authCorrupted ? "Ошибка: учётные данные повреждены или недоступны. Вход невозможен."
                                    : "Ошибка: доступ закрыт после трёх неверных попыток. Программа завершает работу.");
            ImGui::Spacing();
            if (Widgets::button("Закрыть программу", 240.0f, 42.0f)) state.shouldQuit = true;
            ImGui::End();
            return;
        }

        bool enter = false;
        if (Widgets::beginForm("LoginForm", 240.0f)) {
            Widgets::formRow("Имя пользователя"); ImGui::InputText("##LoginUser", state.loginUser, sizeof(state.loginUser));
            Widgets::formRow("Пароль");
            enter = ImGui::InputText("##LoginPass", state.loginPassword, sizeof(state.loginPassword), ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
            Widgets::endForm();
        }
        renderAuthStatus(state);

        if (Widgets::button("Войти", 180.0f, 42.0f) || enter) {
            std::string login = Validator::trim(state.loginUser), pass(state.loginPassword);
            if (login.empty() || pass.empty()) {
                Password::wipe(pass.data(), pass.size());
                state.setNotice(NoticeKind::Error, "Введите имя пользователя и пароль.");
            } else {
                std::string err;
                bool corrupted = false;
                bool ok = auth.verify(login, pass, corrupted, err);
                Password::wipe(pass.data(), pass.size());
                Password::wipe(state.loginPassword, sizeof(state.loginPassword));
                if (ok) {
                    state.authenticated = true;
                    state.setNotice(NoticeKind::Success, "Вход выполнен.");
                    state.screen = Screen::AuditsList;
                    onLoginSuccess();
                } else {
                    if (corrupted) state.authCorrupted = true;
                    state.setNotice(NoticeKind::Error, err);
                }
            }
        }
        ImGui::SameLine();
        if (Widgets::button("Выход", 150.0f, 42.0f)) state.shouldQuit = true;
        ImGui::End();
    }

private:
    static bool beginAuthDialog(const char* title, float width) {
        const ImGuiViewport* vp = ImGui::GetMainViewport();
        float availW = vp->WorkSize.x > 120.0f ? vp->WorkSize.x - 40.0f : 480.0f;
        float availH = vp->WorkSize.y > 120.0f ? vp->WorkSize.y - 40.0f : 400.0f;
        float w = width < availW ? width : availW;
        ImGui::SetNextWindowPos(vp->GetCenter(), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSizeConstraints(ImVec2(w, 0.0f), ImVec2(w + 20.0f < availW ? w + 20.0f : availW, availH));
        ImGuiWindowFlags flags = ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_AlwaysAutoResize;
        return ImGui::Begin(title, nullptr, flags);
    }

    static void renderAuthStatus(const AppState& state) {
        ImGui::Spacing();
        if (!state.notice.empty()) {
            ImVec4 col = state.noticeKind == NoticeKind::Error ? Theme::error()
                : (state.noticeKind == NoticeKind::Success ? Theme::success() : Theme::text());
            Widgets::coloredText(col, state.notice);
            ImGui::Spacing();
        }
        ImGui::Spacing();
    }
};

class App {
public:
    App() : db("sql"), auth(db), catalog(db), audits(db), selections(db, audits) {}

    int run() {
        if (!glfwInit()) { std::fprintf(stderr, "Ошибка: не удалось запустить графическую подсистему.\n"); return 1; }
        glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
        glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
        glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);

        int initW = 1800, initH = 1020;
        if (GLFWmonitor* mon = glfwGetPrimaryMonitor()) {
            int wx = 0, wy = 0, ww = 0, wh = 0;
            glfwGetMonitorWorkarea(mon, &wx, &wy, &ww, &wh);
            if (ww > 0 && wh > 0) {
                initW = (ww * 2) / 3;
                initH = (wh * 2) / 3;
            }
        }
        GLFWwindow* window = glfwCreateWindow(initW, initH, "АУДИТ-ИБ - Аудит информационной безопасности", nullptr, nullptr);
        if (window == nullptr) { glfwTerminate(); return 1; }
        glfwSetWindowSizeLimits(window, 1024, 680, GLFW_DONT_CARE, GLFW_DONT_CARE);
        glfwMakeContextCurrent(window);
        glfwSwapInterval(1);

        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();

        float xs = 1.0f, ys = 1.0f;
        glfwGetWindowContentScale(window, &xs, &ys);
        float dpiScale = std::min(2.0f, std::max(1.0f, std::max(xs, ys)));
        int winW = 0, winH = 0, fbW = 0, fbH = 0;
        glfwGetWindowSize(window, &winW, &winH);
        glfwGetFramebufferSize(window, &fbW, &fbH);
        float fbScale = (winW > 0 && fbW > winW) ? (static_cast<float>(fbW) / static_cast<float>(winW)) : 1.0f;

        Theme::apply(fbScale > 1.05f ? 1.0f : dpiScale);
        Theme::loadFont(io, dpiScale, fbScale);
        ImGui_ImplGlfw_InitForOpenGL(window, true);
        ImGui_ImplOpenGL3_Init("#version 330");

        initializeSession();

        while (!state.shouldQuit) {
            glfwPollEvents();
            if (glfwWindowShouldClose(window)) {
                glfwSetWindowShouldClose(window, GLFW_FALSE);
                if (state.authenticated) requestExit();
                else state.shouldQuit = true;
            }
            ImGui_ImplOpenGL3_NewFrame();
            ImGui_ImplGlfw_NewFrame();
            ImGui::NewFrame();
            renderFrame();
            ImGui::Render();

            glfwGetFramebufferSize(window, &fbW, &fbH);
            glViewport(0, 0, fbW, fbH);
            glClearColor(0.88f, 0.88f, 0.86f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
            glfwSwapBuffers(window);
        }

        state.scanCancel.store(true);
        ImGui_ImplOpenGL3_Shutdown();
        ImGui_ImplGlfw_Shutdown();
        ImGui::DestroyContext();
        glfwDestroyWindow(window);
        glfwTerminate();
        return 0;
    }

private:
    Database db;
    Auth auth;
    Catalog catalog;
    Audits audits;
    Selections selections;
    AppState state;

    void initializeSession() {
        state.resetNewAuditForm(Validator::todayDate());
        DbConfig cfg;
        std::string err;
        if (!db.connectAuto(cfg, err)) {
            state.setDbConfig(cfg);
            state.dbConnected = false;
            state.screen = Screen::DbConnect;
            state.setNotice(NoticeKind::Error, err);
            return;
        }
        state.setDbConfig(cfg);
        state.dbConnected = true;
        onDbConnected();
    }

    bool onDbConnected() {
        std::string err;
        if (!db.initSchema(err)) {
            state.dbConnected = false;
            state.screen = Screen::DbConnect;
            state.setNotice(NoticeKind::Error, err);
            return false;
        }
        if (!catalog.ensureDefault(err)) {
            state.dbConnected = false;
            state.screen = Screen::DbConnect;
            state.setNotice(NoticeKind::Error, err);
            return false;
        }
        if (!auth.exists()) {
            state.setNotice(NoticeKind::Info, "База данных готова к работе. Создайте учётную запись.");
            state.screen = Screen::SetupAuth;
            return true;
        }
        if (!auth.checkIntegrity(err)) {
            state.authCorrupted = true;
            state.setNotice(NoticeKind::Error, err);
        } else {
            state.setNotice(NoticeKind::Info, "База данных готова к работе. Выполните вход.");
        }
        state.screen = Screen::Login;
        return true;
    }

    bool reloadData() {
        std::string err;
        if (!catalog.ensureDefault(err) || !catalog.load(state.catalog, state.catalogVersion, err)) {
            state.catalogLoaded = false;
            state.setNotice(NoticeKind::Error, err);
            return false;
        }
        state.catalogLoaded = true;
        bool auditsOk = refreshAuditsCache();
        selections.listAll(state.savedSelections, err);
        return auditsOk;
    }

    bool refreshAuditsCache() {
        state.auditsDirty = false;
        state.cachedAudits.clear();
        if (!state.catalogLoaded || !db.isConnected()) return false;
        std::vector<Audit> all;
        std::string err;
        if (audits.loadAll(all, err)) {
            for (const auto& item : all) state.cachedAudits.push_back(AuditLogic::summary(item, state.catalog));
            return true;
        }
        state.setNotice(NoticeKind::Error, err);
        return false;
    }

    void requestExit() {
        state.exitInProgressList.clear();
        std::vector<Audit> rows;
        std::string err;
        if (state.catalogLoaded && db.isConnected() && audits.loadInProgress(rows, err)) {
            for (const auto& item : rows) state.exitInProgressList.push_back(AuditLogic::summary(item, state.catalog));
        }
        if (!state.exitInProgressList.empty()) { state.closeAllModals(); state.exitWarningOpen = true; }
        else state.shouldQuit = true;
    }

    void renderFrame() {
        if (!state.dbConnected || state.screen == Screen::DbConnect) {
            AuthView::renderDbConnect(state, db, [&]() { return onDbConnected(); });
            return;
        }
        if (!state.authenticated) {
            if (state.screen == Screen::SetupAuth) AuthView::renderSetup(state, auth);
            else AuthView::renderLogin(state, auth, [&]() { reloadData(); });
            return;
        }

        ServerView::pollScan(state);
        if (state.auditsDirty) refreshAuditsCache();

        const ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->WorkPos);
        ImGui::SetNextWindowSize(vp->WorkSize);
        ImGuiWindowFlags rootFlags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                                     ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoBringToFrontOnFocus;
        if (ImGui::Begin("AuditIbRoot", nullptr, rootFlags)) {
            const ImGuiStyle& st = ImGui::GetStyle();
            const char* headerTitle = "АУДИТ-ИБ - Аудит информационной безопасности компании";
            ImGui::Text("%s", headerTitle);
            std::string userText = "Пользователь: " + auth.currentUser();
            float titleRight = ImGui::CalcTextSize(headerTitle).x + 24.0f;
            float userX = ImGui::GetWindowContentRegionMax().x - ImGui::CalcTextSize(userText.c_str()).x;
            if (userX > titleRight) ImGui::SameLine(userX);
            ImGui::TextDisabled("%s", userText.c_str());
            ImGui::Spacing();

            float statusH = ImGui::GetTextLineHeightWithSpacing() * 2.0f + 12.0f;
            float sidebarW = ImGui::CalcTextSize("14. Проверить и обновить базу").x +
                             st.FramePadding.x * 2.0f + st.WindowPadding.x * 2.0f + st.ScrollbarSize + 36.0f;
            float maxSidebarW = ImGui::GetContentRegionAvail().x * 0.38f;
            if (maxSidebarW > 260.0f && sidebarW > maxSidebarW) sidebarW = maxSidebarW;

            ImGui::BeginChild("Body", ImVec2(0.0f, -statusH), false);
            ImGui::BeginChild("Sidebar", ImVec2(sidebarW, 0.0f), true);
            renderSidebar();
            ImGui::EndChild();
            ImGui::SameLine();
            ImGui::BeginChild("Content", ImVec2(0.0f, 0.0f), true);
            renderActiveScreen();
            ImGui::EndChild();
            ImGui::EndChild();

            ImGui::Spacing();
            if (state.notice.empty()) {
                ImGui::TextDisabled("Готово к работе.");
            } else {
                ImVec4 col = state.noticeKind == NoticeKind::Success ? Theme::success()
                    : (state.noticeKind == NoticeKind::Warning ? Theme::warn()
                    : (state.noticeKind == NoticeKind::Error ? Theme::error() : Theme::text()));
                Widgets::coloredText(col, state.notice);
            }
            Widgets::auditCardModal(state, [&](const Audit& audit) { CheckView::open(state, audit); });
            renderExitWarningModal();
        }
        ImGui::End();
    }

    void renderSidebar() {
        float navH = ImGui::GetFrameHeight() + 6.0f;
        auto nav = [&](const char* label, Screen scr) {
            bool active = (state.screen == scr);
            if (active) {
                ImGui::PushStyleColor(ImGuiCol_Button, Theme::activeButton());
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, Theme::activeButtonHover());
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, Theme::activeButton());
                ImGui::PushStyleColor(ImGuiCol_Text, Theme::activeButtonText());
            }
            if (ImGui::Button(label, ImVec2(-1.0f, navH))) {
                state.screen = scr;
                if (scr == Screen::AuditsList || scr == Screen::ContinueAudit || scr == Screen::ServerCheck) state.auditsDirty = true;
                else if (scr == Screen::ViewSelection) { std::string err; selections.listAll(state.savedSelections, err); }
            }
            if (active) ImGui::PopStyleColor(4);
        };

        ImGui::TextDisabled("АУДИТЫ");
        nav("1. Новый аудит", Screen::NewAudit);
        nav("2. Продолжить аудит", Screen::ContinueAudit);
        nav("3. Все аудиты", Screen::AuditsList);
        nav("4. Изменить аудит", Screen::EditAudit);
        nav("5. Удалить аудит", Screen::DeleteAudit);

        ImGui::Spacing(); ImGui::TextDisabled("ТЕХПРОВЕРКА");
        nav("6. Проверка сервера", Screen::ServerCheck);

        ImGui::Spacing(); ImGui::TextDisabled("ПОИСК И ОТБОР");
        nav("7. Поиск по ИНН", Screen::SearchInn);
        nav("8. Сортировка", Screen::SortAudits);
        nav("9. Фильтрация", Screen::FilterAudits);
        nav("10. Сохранить выборку", Screen::ExportSelection);
        nav("11. Сохранённые выборки", Screen::ViewSelection);

        ImGui::Spacing(); ImGui::TextDisabled("ОТЧЁТЫ");
        nav("12. Заключение и выгрузка", Screen::AuditReport);

        ImGui::Spacing(); ImGui::TextDisabled("СПРАВОЧНИК");
        nav("13. Справочник требований", Screen::Catalog);

        ImGui::Spacing(); ImGui::TextDisabled("БАЗА ДАННЫХ");
        if (ImGui::Button("14. Проверить и обновить базу", ImVec2(-1.0f, navH))) {
            std::string err;
            if (!db.initSchema(err)) state.setNotice(NoticeKind::Error, err);
            else {
                state.invalidateAuditViews(0);
                if (reloadData()) state.setNotice(NoticeKind::Success, "База данных проверена, список обновлён.");
            }
        }
        ImGui::Spacing();
        if (ImGui::Button("0. Выход из программы", ImVec2(-1.0f, navH))) requestExit();
    }

    void renderActiveScreen() {
        if (!state.catalogLoaded) {
            Widgets::coloredText(Theme::error(), "Справочник требований не загружен.");
            if (Widgets::button("Повторить загрузку", 220.0f, 42.0f)) reloadData();
            return;
        }
        switch (state.screen) {
            case Screen::AuditsList:      AuditsView::renderList(state); break;
            case Screen::NewAudit:        AuditsView::renderNew(state, audits); break;
            case Screen::ContinueAudit:   AuditsView::renderContinue(state); break;
            case Screen::EditAudit:       AuditsView::renderEdit(state, audits); break;
            case Screen::DeleteAudit:     AuditsView::renderDelete(state, audits, selections); break;
            case Screen::ServerCheck:     ServerView::render(state, audits); break;
            case Screen::SearchInn:       QueryView::renderSearchInn(state, audits); break;
            case Screen::SortAudits:      QueryView::renderSort(state, audits); break;
            case Screen::FilterAudits:    QueryView::renderFilter(state, audits); break;
            case Screen::ExportSelection: QueryView::renderSaveSelection(state, selections); break;
            case Screen::ViewSelection:   QueryView::renderViewSelection(state, selections); break;
            case Screen::AuditCheck:      CheckView::render(state, audits); break;
            case Screen::AuditReport:     ReportView::render(state, audits); break;
            case Screen::Catalog:         CatalogView::render(state, catalog); break;
            default: break;
        }
    }

    void renderExitWarningModal() {
        if (state.exitWarningOpen) ImGui::OpenPopup("Подтверждение выхода");
        Widgets::centerModal();
        if (!ImGui::BeginPopupModal("Подтверждение выхода", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
        ImGui::TextWrapped("Есть незавершённые аудиты:");
        for (const auto& item : state.exitInProgressList) {
            ImGui::BulletText("%s (ИНН %s, проверено %zu из %zu)",
                              item.audit.companyName.c_str(), item.audit.inn.c_str(), item.checkedCount, item.applicableCount);
        }
        ImGui::Spacing();
        if (Widgets::button("Да, выйти", 160.0f, 40.0f)) { state.exitWarningOpen = false; state.shouldQuit = true; ImGui::CloseCurrentPopup(); }
        ImGui::SameLine();
        if (Widgets::button("Остаться", 160.0f, 40.0f)) { state.exitWarningOpen = false; ImGui::CloseCurrentPopup(); }
        ImGui::EndPopup();
    }
};

