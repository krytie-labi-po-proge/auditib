#pragma once

#include <array>
#include <cstring>
#include <string>
#include <vector>

constexpr size_t maxControls = 96;
constexpr size_t builtinControlCount = 40;
constexpr size_t domainCount = 8;
constexpr size_t maxFilterConditions = 4;
constexpr int maxLoginAttempts = 3;

enum class Status { InProgress, Completed };
enum class Answer { Unanswered, No, Partial, Yes, YesNoProof, NotApplicable };
enum class Rating { None, Critical, Low, Acceptable, High };
enum class FilterField { Inn, Company, Auditor, StartDate, EndDate, Status, TotalIndex, Rating, DomainIndex };
enum class FilterOp { Equal, NotEqual, Less, LessOrEqual, Greater, GreaterOrEqual, Contains };
enum class SortField { Inn, Company, StartDate, Status, TotalIndex, Rating };
enum class SortDir { Asc, Desc };
enum class ControlField { Name, HowToCheck, Source, Recommendation };

struct Format {
    static std::string domainName(int domainId) {
        static const char* names[domainCount] = {
            "Политики и организация ИБ", "Управление доступом", "Защита сети и периметра",
            "Рабочие станции и серверы", "Журналирование и мониторинг", "Резервное копирование",
            "Физическая безопасность", "Персонал и инциденты"
        };
        return (domainId >= 1 && domainId <= static_cast<int>(domainCount)) ? names[domainId - 1] : "Неизвестный раздел";
    }

    static std::string status(Status s) { return s == Status::Completed ? "Завершён" : "В работе"; }
    static std::string selectionKind(const std::string& kind) { return kind == "archive" ? "Архив" : "Выборка"; }

    static std::string rating(Rating r) {
        static const char* labels[] = {"-", "критичный", "низкий", "приемлемый", "высокий"};
        int i = static_cast<int>(r);
        return (i >= 0 && i < 5) ? labels[i] : "-";
    }

    static std::string ratingUpper(Rating r) {
        static const char* labels[] = {"-", "КРИТИЧНЫЙ", "НИЗКИЙ", "ПРИЕМЛЕМЫЙ", "ВЫСОКИЙ"};
        int i = static_cast<int>(r);
        return (i >= 0 && i < 5) ? labels[i] : "-";
    }

    static std::string answer(Answer a) {
        static const char* labels[] = {
            "не проверено", "не реализовано", "частично", "выполнено", "частично, без документов", "не используется"
        };
        int i = static_cast<int>(a);
        return (i >= 0 && i < 6) ? labels[i] : "не проверено";
    }

    static void copyToBuffer(char* dest, size_t destSize, const std::string& src) {
        if (destSize == 0) return;
        std::memset(dest, 0, destSize);
        size_t len = src.size() < destSize - 1 ? src.size() : destSize - 1;
        if (len < src.size()) {
            while (len > 0 && (static_cast<unsigned char>(src[len]) & 0xC0) == 0x80) --len;
        }
        std::memcpy(dest, src.data(), len);
    }
};

struct Audit {
    int id = 0;
    int catalogVersion = 1;
    Status status = Status::InProgress;
    std::string inn, startDate, endDate, companyName, auditor, comment;
    std::array<Answer, maxControls> answers{};

    Answer answer(int slotId) const {
        return (slotId >= 0 && slotId < static_cast<int>(maxControls)) ? answers[slotId] : Answer::Unanswered;
    }

    void setAnswer(int slotId, Answer value) {
        if (slotId >= 0 && slotId < static_cast<int>(maxControls)) answers[slotId] = value;
    }
};

struct Control {
    int slotId = 0, domainId = 1, controlNumber = 1, weight = 1;
    bool isMeasurable = false, isCustom = false, higherIsBetter = true;
    int partialThreshold = 0, yesThreshold = 0;
    int addedVersion = 1, archivedVersion = 0;
    std::string name, howToCheck, source, recommendation, measurePrompt;

    std::string code() const { return std::to_string(domainId) + "." + std::to_string(controlNumber); }
    bool isArchived() const { return archivedVersion != 0; }
    bool isActiveIn(int version) const {
        return addedVersion <= version && (archivedVersion == 0 || archivedVersion > version);
    }
};

struct User { std::string login, passwordHash; };
struct SelectionInfo { std::string name, kind, conditionText; };

struct FilterCondition {
    FilterField field = FilterField::TotalIndex;
    FilterOp op = FilterOp::Less;
    std::string textValue;
    int intValue = 0;
    int domainId = 1;

    std::string text() const {
        static const char* ops[] = {"равно", "не равно", "меньше", "не больше", "больше", "не меньше", "содержит"};
        int oi = static_cast<int>(op);
        std::string opStr = (oi >= 0 && oi < 7) ? ops[oi] : "?";
        switch (field) {
            case FilterField::Inn: return "ИНН организации " + opStr + " «" + textValue + "»";
            case FilterField::Company: return "Название организации " + opStr + " «" + textValue + "»";
            case FilterField::Auditor: return "Аудитор " + opStr + " «" + textValue + "»";
            case FilterField::StartDate: return "Дата начала " + opStr + " " + textValue;
            case FilterField::EndDate: return "Дата завершения " + opStr + " " + textValue;
            case FilterField::Status: return "Статус аудита " + opStr + " «" + Format::status(static_cast<Status>(intValue)) + "»";
            case FilterField::TotalIndex: return "Общий индекс " + opStr + " " + std::to_string(intValue) + "%";
            case FilterField::Rating: return "Итоговый рейтинг " + opStr + " «" + Format::rating(static_cast<Rating>(intValue)) + "»";
            case FilterField::DomainIndex: return "Индекс раздела " + std::to_string(domainId) + " " + opStr + " " + std::to_string(intValue) + "%";
        }
        return "";
    }
};

struct FilterQuery {
    std::vector<FilterCondition> conditions;
    std::string text() const {
        std::string out;
        for (size_t i = 0; i < conditions.size(); ++i) {
            if (i > 0) out += " И ";
            out += conditions[i].text();
        }
        return out;
    }
};

struct DomainStat {
    int domainId = 0;
    size_t applicableCount = 0, checkedCount = 0, scoredCount = 0;
    double totalWeight = 0.0, weightedScore = 0.0;
    int indexPercent = 0, previousIndexPercent = 0, deltaPercent = 0;
    bool hasPreviousIndex = false;
};

struct NonCompliance {
    std::string code, name;
    Answer answer = Answer::No;
    int weight = 1;
    double riskPotential = 0.0;
    std::string recommendation;
};

struct AuditReport {
    Audit audit;
    bool hasPreviousAudit = false, ratingCapped = false;
    std::string previousAuditDate, capReasonCode;
    size_t applicableCount = 0, scoredCount = 0, notImplementedCount = 0, partialCount = 0;
    int totalIndexPercent = 0, previousTotalIndexPercent = 0, totalDeltaPercent = 0;
    double totalWeight = 0.0, totalWeightedScore = 0.0;
    Rating finalRating = Rating::None;
    std::array<DomainStat, domainCount> domains{};
    std::vector<NonCompliance> nonCompliances;
};

struct AuditSummary {
    Audit audit;
    size_t checkedCount = 0, applicableCount = 0;
    bool hasIndex = false, ratingCapped = false;
    int indexPercent = 0;
    Rating rating = Rating::None;
};

struct SavedScan {
    std::string scannedAt, targetHost, connectionMode, osInfo, openPorts, summaryText;
};

struct PortInfo {
    int port = 0;
    std::string serviceName;
    bool isOpen = false;
    int riskLevel = 0;
};

struct CheckItem {
    std::string controlCode, title, details;
    Answer suggestedAnswer = Answer::Unanswered;
};

struct ScanResult {
    bool success = false;
    std::string errorMessage, scannedAt, targetHost, connectionMode, osInfo, portListSource;
    std::vector<PortInfo> ports;
    std::vector<CheckItem> checks;
    std::string openPortsSummary, protocolSummary;
};
