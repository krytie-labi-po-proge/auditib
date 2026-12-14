#pragma once

#include "Models.hpp"
#include "Security.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

class AuditLogic {
public:
    static std::vector<Control> builtinControls() {
        std::vector<Control> list;
        list.reserve(builtinControlCount);

        auto add = [&](int domainId, int number, int weight, const char* name, const char* howToCheck,
                       const char* source, const char* recommendation, bool measurable = false,
                       int partialThr = 0, int yesThr = 0, bool higherIsBetter = true,
                       const char* measurePrompt = "") {
            Control c;
            c.slotId = static_cast<int>(list.size());
            c.domainId = domainId;
            c.controlNumber = number;
            c.weight = weight;
            c.isMeasurable = measurable;
            c.higherIsBetter = higherIsBetter;
            c.partialThreshold = partialThr;
            c.yesThreshold = yesThr;
            c.name = name;
            c.howToCheck = howToCheck;
            c.source = source;
            c.recommendation = recommendation;
            c.measurePrompt = measurePrompt;
            list.push_back(std::move(c));
        };

        add(1, 1, 2,
            "Утверждённая политика информационной безопасности",
            "Запросить утверждённую политику ИБ и проверить дату последнего пересмотра (не старше 1 года).",
            "ГОСТ Р ИСО/МЭК 27001, п. 5.2, А.5.1.1",
            "Разработать, утвердить приказом и ежегодно пересматривать политику ИБ компании.");
        add(1, 2, 2,
            "Назначение ответственного за информационную безопасность",
            "Проверить приказ о назначении ответственного за ИБ и его должностную инструкцию.",
            "ГОСТ Р ИСО/МЭК 27001, п. 5.3, А.6.1.1",
            "Издать приказ о назначении ответственного за организацию защиты информации и закрепить полномочия.");
        add(1, 3, 2,
            "Инвентаризация информационных активов",
            "Запросить актуальный реестр серверов, рабочих станций, ПО и владельцев активов.",
            "ГОСТ Р ИСО/МЭК 27002, А.8.1.1",
            "Вести единый реестр информационных активов с назначением владельцев и классификацией данных.");
        add(1, 4, 1,
            "Оценка рисков информационной безопасности",
            "Проверить отчёт об оценке рисков ИБ и план обработки рисков за текущий период.",
            "ГОСТ Р ИСО/МЭК 27001, п. 6.1.2",
            "Проводить ежегодную оценку рисков ИБ и утверждать план мероприятий по их снижению.");
        add(1, 5, 2,
            "Организационно-распорядительная документация по ПДн",
            "Проверить наличие политики обработки ПДн, модели угроз, актов определения уровня защищённости и уведомления РКН.",
            "152-ФЗ, ст. 18.1; Приказ ФСТЭК № 21",
            "Актуализировать комплект документов по 152-ФЗ, модель угроз ИСПДн и уведомление в Роскомнадзор.");

        add(2, 1, 3,
            "Политика паролей пользователей",
            "Проверить групповые политики домена (GPO) или настройки аутентификации на минимальную длину и сложность пароля.",
            "ГОСТ Р ИСО/МЭК 27002, А.9.4.3",
            "Установить минимальную длину пароля не менее 12 символов с требованиями сложности и блокировкой подбора.",
            true, 8, 12, true,
            "Мин. длина пароля [знаков, 0 - нет]");
        add(2, 2, 3,
            "Ограничение и разделение привилегированных учётных записей",
            "Проверить состав групп администраторов домена и наличие отдельных учётных записей для повседневной работы.",
            "ГОСТ Р ИСО/МЭК 27002, А.9.2.3",
            "Исключить повседневную работу под правами администратора, ограничить состав привилегированных групп.");
        add(2, 3, 3,
            "Пересмотр прав доступа",
            "Запросить отчёт о последнем пересмотре, сверить 5 учётных записей с заявками на доступ.",
            "ГОСТ Р ИСО/МЭК 27001-2021, прил. А, А.9.2.5",
            "Внедрить регулярный квартальный пересмотр прав доступа пользователей и своевременный отзыв прав при смене роли.");
        add(2, 4, 2,
            "Разграничение доступа к информационным системам ПДн",
            "Проверить матрицу доступа к ИСПДн и отсутствие общих учётных записей при работе с ПДн.",
            "Приказ ФСТЭК № 21, ИАФ.1, УПД.1",
            "Настроить ролевое разграничение доступа к ИСПДн и запретить использование групповых учётных записей.");
        add(2, 5, 2,
            "Многофакторная аутентификация при удалённом доступе",
            "Проверить настройки VPN-шлюза и корпоративных сервисов на обязательный запрос второго фактора (MFA).",
            "ГОСТ Р ИСО/МЭК 27002, А.9.4.2",
            "Включить обязательную многофакторную аутентификацию для всех каналов удалённого доступа.");

        add(3, 1, 3,
            "Межсетевое экранирование периметра",
            "Проверить конфигурацию межсетевого экрана, отсутствие разрешающих правил для всех адресов и портов и список открытых портов.",
            "ГОСТ Р ИСО/МЭК 27002, А.13.1.1",
            "Внедрить политику запрета по умолчанию на периметре, закрыть неиспользуемые порты и документировать правила.");
        add(3, 2, 2,
            "Сегментация локальной сети",
            "Проверить схему VLAN: отделены ли серверы, пользовательский сегмент, гостевой Wi-Fi и контур управления.",
            "ГОСТ Р ИСО/МЭК 27002, А.13.1.3",
            "Выделить изолированные VLAN для серверов, администрирования, пользователей и гостевой сети.");
        add(3, 3, 2,
            "Шифрованный канал удалённого доступа (VPN / SSH)",
            "Проверить протоколы VPN и SSH, сроки действия сертификатов и запрет прямого доступа к RDP и Telnet из сети Интернет.",
            "ГОСТ Р ИСО/МЭК 27002, А.6.2.2, А.13.2.1",
            "Организовать удалённый доступ через VPN или SSH по ключам, закрыв прямой доступ к RDP, Telnet и FTP.");
        add(3, 4, 2,
            "Регламентация и фильтрация удалённых подключений",
            "Проверить списки допущенных к VPN сотрудников, ограничение длительности сеансов и запрет раздельного туннелирования.",
            "ГОСТ Р ИСО/МЭК 27002, А.6.2.2",
            "Ограничить доступ к VPN утверждённым списком пользователей, настроить автоматическое завершение неактивных сеансов.");
        add(3, 5, 3,
            "Изоляция и защита периметра значимых объектов КИИ",
            "Проверить физическое или сертифицированное межсетевое отделение сегмента КИИ от сетей общего пользования.",
            "187-ФЗ; Приказ ФСТЭК № 239, ЗИС.3",
            "Изолировать сегмент объектов КИИ сертифицированными МСЭ и исключить неконтролируемые подключения.");

        add(4, 1, 3,
            "Своевременная установка обновлений безопасности",
            "Проверить отчёт системы управления обновлениями (WSUS / репозитории) по срокам закрытия критичных уязвимостей.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.6.1",
            "Обеспечить установку критичных обновлений безопасности не позднее 14 дней с момента публикации.",
            true, 30, 14, false,
            "Срок установки обновлений [дней]");
        add(4, 2, 2,
            "Антивирусная защита рабочих станций и серверов",
            "Проверить консоль централизованного антивируса: охват узлов, актуальность баз и защиту настроек от отключения.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.2.1",
            "Обеспечить 100% охват узлов антивирусным ПО с автоматическим обновлением баз и защитой настроек паролем.");
        add(4, 3, 2,
            "Контроль установки стороннего ПО и базовая безопасная настройка ОС",
            "Проверить отсутствие прав установки ПО у обычных пользователей и отключение неиспользуемых служб на серверах.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.5.1",
            "Ограничить установку программ перечнем разрешённого ПО и применять базовые шаблоны безопасной настройки ОС.");
        add(4, 4, 2,
            "Шифрование дисков мобильных и удалённых рабочих станций",
            "Выборочно проверить 5 ноутбуков удалённых сотрудников на включённое полнодисковое шифрование (BitLocker / LUKS).",
            "ГОСТ Р ИСО/МЭК 27002, А.6.2.1, А.10.1.1",
            "Включить полнодисковое шифрование на всех ноутбуках и удалённых рабочих станциях с централизованным хранением ключей.");
        add(4, 5, 3,
            "Контроль целостности ПО и доверенная загрузка на объектах КИИ",
            "Проверить наличие средств доверенной загрузки и регламент проверки контрольных сумм системных файлов КИИ.",
            "Приказ ФСТЭК № 239, ОЦЛ.1, ОЦЛ.2",
            "Внедрить сертифицированные средства контроля целостности и доверенной загрузки на значимых объектах КИИ.");

        add(5, 1, 2,
            "Регистрация событий безопасности на серверах и в домене",
            "Проверить политики аудита ОС: фиксируются ли входы, ошибки входа, смена прав и запуск привилегированных процессов.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.4.1",
            "Включить детальную регистрацию событий аутентификации, управления правами и изменений политик на всех серверах.");
        add(5, 2, 2,
            "Централизованный сбор журналов",
            "Проверить передачу журналов с критичных серверов и сетевых устройств на выделенный сервер сбора журналов (syslog / SIEM).",
            "ГОСТ Р ИСО/МЭК 27002, А.12.4.2",
            "Развернуть централизованный сервер сбора журналов (syslog / SIEM) и защитить архивы журналов от изменения.");
        add(5, 3, 1,
            "Синхронизация системного времени (NTP)",
            "Сверить настройки NTP на контроллерах домена, серверах и сетевых устройствах.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.4.4",
            "Настроить единый достоверный источник синхронизации времени NTP для всех узлов инфраструктуры.");
        add(5, 4, 2,
            "Регистрация событий безопасности и хранение журналов в ИСПДн",
            "Проверить глубину хранения журналов доступа к ПДн и регистрацию выгрузок из баз персональных данных.",
            "Приказ ФСТЭК № 21, РСБ.1, РСБ.3",
            "Обеспечить регистрацию операций доступа к ПДн и хранение журналов в соответствии с требованиями Приказа ФСТЭК № 21.");
        add(5, 5, 3,
            "Взаимодействие с ГосСОПКА и мониторинг инцидентов КИИ",
            "Проверить регламент передачи сведений о компьютерных инцидентах в НКЦКИ и настройку средств обнаружения вторжений.",
            "187-ФЗ; Приказ ФСТЭК № 239, ИНЦ.1, ОБВ.1",
            "Настроить средства обнаружения вторжений и утвердить регламент информирования НКЦКИ (ГосСОПКА).");

        add(6, 1, 3,
            "Регулярное резервное копирование критичных данных",
            "Проверить расписание резервного копирования и журналы успешного выполнения за последние 30 дней.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.3.1",
            "Настроить ежедневное автоматическое резервное копирование критичных баз данных и конфигураций.");
        add(6, 2, 2,
            "Изолированное хранение резервных копий (правило 3-2-1)",
            "Проверить наличие автономной или защищённой от изменения резервной копии, недоступной для вредоносного ПО из рабочей сети.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.3.1",
            "Обеспечить хранение минимум одной резервной копии на изолированном или защищённом от изменения носителе.");
        add(6, 3, 2,
            "Периодическое тестирование восстановления из резервных копий",
            "Запросить акты или протоколы тестового восстановления из резервных копий за последний квартал.",
            "ГОСТ Р ИСО/МЭК 27002, А.12.3.1",
            "Проводить ежеквартальное тестовое восстановление критичных систем с фиксацией времени восстановления.",
            true, 180, 90, false,
            "Дней с последнего теста восстановления");
        add(6, 4, 1,
            "Шифрование и контроль доступа к резервным копиям с ПДн",
            "Проверить шифрование архивов резервных копий ИСПДн и список лиц с доступом к хранилищу резервных копий.",
            "Приказ ФСТЭК № 21, ОДТ.2",
            "Включить шифрование резервных копий, содержащих ПДн, и ограничить круг администраторов хранилища.");
        add(6, 5, 2,
            "План обеспечения непрерывности и восстановления объектов КИИ",
            "Проверить утверждённый план восстановления функционирования значимого объекта КИИ после нештатных ситуаций.",
            "Приказ ФСТЭК № 239, ОДТ.1, ОДТ.5",
            "Разработать и апробировать план восстановления значимых объектов КИИ с заданными показателями доступности.");

        add(7, 1, 2,
            "Контроль физического доступа в серверные помещения",
            "Проверить наличие СКУД или замка, журнала посещений серверной и списка лиц с правом доступа.",
            "ГОСТ Р ИСО/МЭК 27002, А.11.1.2",
            "Ограничить физический доступ в серверную по СКУД, вести регистрацию всех посещений.");
        add(7, 2, 1,
            "Защита от перебоев электропитания и климатический контроль",
            "Осмотреть серверную на наличие ИБП, датчиков температуры/влажности и средств пожаротушения.",
            "ГОСТ Р ИСО/МЭК 27002, А.11.2.2",
            "Оснастить серверное помещение ИБП, резервным охлаждением и системой мониторинга климата.");
        add(7, 3, 2,
            "Учёт и безопасное хранение съёмных носителей с ПДн",
            "Проверить журнал учёта машинных носителей ПДн, сейфы и порядок их гарантированного уничтожения.",
            "Постановление Правительства № 687; Приказ ФСТЭК № 21, ЗНИ.1",
            "Вести поэкземплярный учёт машинных носителей ПДн, хранить их в запираемых шкафах и оформлять акты уничтожения.");
        add(7, 4, 2,
            "Охраняемый контролируемый периметр объектов КИИ",
            "Проверить границы контролируемой зоны объектов КИИ, пропускной режим и видеонаблюдение на входах.",
            "Приказ ФСТЭК № 239, ОФЗ.1, ОФЗ.2",
            "Обеспечить круглосуточный контроль и видеонаблюдение на входах в контролируемую зону объектов КИИ.");
        add(7, 5, 2,
            "Физическая защита кабельных линий и телекоммуникационных шкафов КИИ",
            "Осмотреть коммутационные шкафы сегмента КИИ на наличие замков, опечатывания и защиты кабельных трасс.",
            "Приказ ФСТЭК № 239, ОФЗ.3",
            "Запирать и опечатывать телекоммуникационные шкафы КИИ, защитить кабельные трассы от несанкционированного доступа.");

        add(8, 1, 2,
            "Обучение и инструктаж сотрудников по ИБ",
            "Проверить журналы вводного и ежегодного инструктажа по ИБ и программы повышения осведомлённости сотрудников.",
            "ГОСТ Р ИСО/МЭК 27002, А.7.2.2",
            "Проводить обязательный инструктаж при приёме на работу и ежегодное обучение сотрудников основам ИБ.");
        add(8, 2, 2,
            "Порядок блокировки учётных записей при увольнении",
            "Сверить список 5 последних уволенных сотрудников с датой отключения их учётных записей в службе каталогов и почте.",
            "ГОСТ Р ИСО/МЭК 27002, А.7.3.1, А.9.2.6",
            "Настроить регламент взаимодействия кадровой службы и подразделения ИТ для блокировки всех доступов сотрудника в день увольнения.");
        add(8, 3, 2,
            "Регламент реагирования на инциденты ИБ",
            "Проверить наличие инструкции реагирования на инциденты, контактов ответственных и журнала инцидентов.",
            "ГОСТ Р ИСО/МЭК 27002, А.16.1.1",
            "Утвердить регламент реагирования на инциденты ИБ с распределением ролей и каналами эскалации.");
        add(8, 4, 1,
            "Соглашения о конфиденциальности с персоналом и подрядчиками",
            "Выборочно проверить наличие подписанных обязательств о неразглашении у сотрудников и внешних подрядчиков.",
            "ГОСТ Р ИСО/МЭК 27002, А.7.1.2, А.15.1.2",
            "Оформлять обязательства о неразглашении конфиденциальной информации со всеми сотрудниками и подрядчиками.");
        add(8, 5, 2,
            "Специализированная подготовка и допуск персонала объектов КИИ",
            "Проверить список лиц, допущенных к эксплуатации значимых объектов КИИ, и документы о повышении квалификации по ИБ.",
            "Приказ ФСТЭК № 239, ИНФ.1, ОП.2",
            "Организовать регулярное обучение персонала, обслуживающего объекты КИИ, и актуализировать перечень допущенных лиц.");

        return list;
    }

    static std::vector<const Control*> applicableControls(const Audit& audit, const std::vector<Control>& catalog) {
        std::vector<const Control*> out;
        for (const auto& c : catalog) {
            if (c.isActiveIn(audit.catalogVersion)) out.push_back(&c);
        }
        std::sort(out.begin(), out.end(), [](const Control* a, const Control* b) {
            return a->domainId != b->domainId ? a->domainId < b->domainId : a->controlNumber < b->controlNumber;
        });
        return out;
    }

    static Answer evaluateMeasurable(const Control& c, int value) {
        if (c.higherIsBetter) return value >= c.yesThreshold ? Answer::Yes : (value >= c.partialThreshold ? Answer::Partial : Answer::No);
        return value <= c.yesThreshold ? Answer::Yes : (value <= c.partialThreshold ? Answer::Partial : Answer::No);
    }

    static double score(Answer ans) {
        if (ans == Answer::Yes) return 1.0;
        if (ans == Answer::Partial || ans == Answer::YesNoProof) return 0.5;
        return 0.0;
    }

    static Rating ratingFromIndex(int index) {
        if (index >= 85) return Rating::High;
        if (index >= 70) return Rating::Acceptable;
        return index >= 50 ? Rating::Low : Rating::Critical;
    }

    static void countProgress(const Audit& audit, const std::vector<Control>& catalog, size_t& checked, size_t& applicable) {
        checked = 0;
        applicable = 0;
        for (const auto& c : catalog) {
            if (!c.isActiveIn(audit.catalogVersion)) continue;
            ++applicable;
            if (audit.answer(c.slotId) != Answer::Unanswered) ++checked;
        }
    }

    static size_t countScored(const Audit& audit, const std::vector<Control>& catalog) {
        size_t count = 0;
        for (const auto& c : catalog) {
            if (!c.isActiveIn(audit.catalogVersion)) continue;
            Answer a = audit.answer(c.slotId);
            if (a != Answer::Unanswered && a != Answer::NotApplicable) ++count;
        }
        return count;
    }

    static std::array<DomainStat, domainCount> domainStats(const Audit& audit, const std::vector<Control>& catalog) {
        std::array<DomainStat, domainCount> stats{};
        for (size_t i = 0; i < domainCount; ++i) stats[i].domainId = static_cast<int>(i + 1);
        for (const auto& c : catalog) {
            if (!c.isActiveIn(audit.catalogVersion) || c.domainId < 1 || c.domainId > static_cast<int>(domainCount)) continue;
            DomainStat& ds = stats[c.domainId - 1];
            ++ds.applicableCount;
            Answer a = audit.answer(c.slotId);
            if (a != Answer::Unanswered) ++ds.checkedCount;
            if (a != Answer::Unanswered && a != Answer::NotApplicable) {
                ++ds.scoredCount;
                ds.totalWeight += c.weight;
                ds.weightedScore += c.weight * score(a);
            }
        }
        for (auto& ds : stats) {
            if (ds.totalWeight > 0.0) ds.indexPercent = static_cast<int>(std::lround((ds.weightedScore / ds.totalWeight) * 100.0));
        }
        return stats;
    }

    static AuditSummary summary(const Audit& audit, const std::vector<Control>& catalog) {
        AuditSummary s;
        s.audit = audit;
        countProgress(audit, catalog, s.checkedCount, s.applicableCount);
        if (audit.status == Status::Completed) {
            AuditReport rep = report(audit, nullptr, catalog);
            if (rep.totalWeight > 0.0) {
                s.hasIndex = true;
                s.indexPercent = rep.totalIndexPercent;
                s.rating = rep.finalRating;
                s.ratingCapped = rep.ratingCapped;
            }
        }
        return s;
    }

    static AuditReport report(const Audit& audit, const Audit* previousAudit, const std::vector<Control>& catalog) {
        AuditReport rep;
        rep.audit = audit;
        rep.domains = domainStats(audit, catalog);

        std::array<DomainStat, domainCount> prevDomains{};
        if (previousAudit != nullptr) {
            rep.hasPreviousAudit = true;
            rep.previousAuditDate = !previousAudit->endDate.empty() ? previousAudit->endDate : previousAudit->startDate;
            prevDomains = domainStats(*previousAudit, catalog);
            double prevWeight = 0.0, prevScore = 0.0;
            for (const auto& d : prevDomains) { prevWeight += d.totalWeight; prevScore += d.weightedScore; }
            if (prevWeight > 0.0) rep.previousTotalIndexPercent = static_cast<int>(std::lround((prevScore / prevWeight) * 100.0));
        }

        for (size_t i = 0; i < domainCount; ++i) {
            rep.applicableCount += rep.domains[i].applicableCount;
            rep.scoredCount += rep.domains[i].scoredCount;
            rep.totalWeight += rep.domains[i].totalWeight;
            rep.totalWeightedScore += rep.domains[i].weightedScore;
            if (rep.hasPreviousAudit && prevDomains[i].totalWeight > 0.0) {
                rep.domains[i].hasPreviousIndex = true;
                rep.domains[i].previousIndexPercent = prevDomains[i].indexPercent;
                if (rep.domains[i].totalWeight > 0.0) rep.domains[i].deltaPercent = rep.domains[i].indexPercent - prevDomains[i].indexPercent;
            }
        }

        if (rep.totalWeight > 0.0) {
            rep.totalIndexPercent = static_cast<int>(std::lround((rep.totalWeightedScore / rep.totalWeight) * 100.0));
            rep.finalRating = ratingFromIndex(rep.totalIndexPercent);
        }
        if (rep.hasPreviousAudit) rep.totalDeltaPercent = rep.totalIndexPercent - rep.previousTotalIndexPercent;

        for (const Control* c : applicableControls(audit, catalog)) {
            Answer a = audit.answer(c->slotId);
            if (a == Answer::No) {
                ++rep.notImplementedCount;
                if (c->weight == 3 && !rep.ratingCapped && static_cast<int>(rep.finalRating) > static_cast<int>(Rating::Low)) {
                    rep.finalRating = Rating::Low;
                    rep.ratingCapped = true;
                    rep.capReasonCode = c->code();
                }
            } else if (a == Answer::Partial || a == Answer::YesNoProof) {
                ++rep.partialCount;
            }
            if (a == Answer::No || a == Answer::Partial || a == Answer::YesNoProof) {
                rep.nonCompliances.push_back({c->code(), c->name, a, c->weight, c->weight * (1.0 - score(a)), c->recommendation});
            }
        }

        std::sort(rep.nonCompliances.begin(), rep.nonCompliances.end(), [](const NonCompliance& a, const NonCompliance& b) {
            if (std::fabs(a.riskPotential - b.riskPotential) > 1e-6) return a.riskPotential > b.riskPotential;
            return a.weight != b.weight ? a.weight > b.weight : a.code < b.code;
        });
        return rep;
    }

    static bool matchesFilter(const Audit& audit, const FilterQuery& query, const std::vector<Control>& catalog) {
        for (const auto& cond : query.conditions) {
            if (!matchesCondition(audit, cond, catalog)) return false;
        }
        return true;
    }

    static void sortSummaries(std::vector<AuditSummary>& rows, SortField field, SortDir dir) {
        bool asc = (dir == SortDir::Asc);
        std::sort(rows.begin(), rows.end(), [&](const AuditSummary& a, const AuditSummary& b) {
            if (field == SortField::TotalIndex || field == SortField::Rating) {
                if (a.hasIndex != b.hasIndex) return a.hasIndex;
                if (!a.hasIndex) return a.audit.id < b.audit.id;
            }
            int cmp = 0;
            switch (field) {
                case SortField::Inn: cmp = a.audit.inn.compare(b.audit.inn); break;
                case SortField::Company: cmp = lowerUtf8(a.audit.companyName).compare(lowerUtf8(b.audit.companyName)); break;
                case SortField::StartDate: cmp = a.audit.startDate.compare(b.audit.startDate); break;
                case SortField::Status: cmp = static_cast<int>(a.audit.status) - static_cast<int>(b.audit.status); break;
                case SortField::TotalIndex: cmp = a.indexPercent - b.indexPercent; break;
                case SortField::Rating: cmp = static_cast<int>(a.rating) - static_cast<int>(b.rating); break;
            }
            return cmp == 0 ? (a.audit.id < b.audit.id) : (asc ? cmp < 0 : cmp > 0);
        });
    }

    static std::string lowerUtf8(const std::string& input) {
        std::string out;
        out.reserve(input.size());
        for (size_t i = 0; i < input.size(); ++i) {
            unsigned char c0 = static_cast<unsigned char>(input[i]);
            if (c0 >= 'A' && c0 <= 'Z') {
                out.push_back(static_cast<char>(c0 + ('a' - 'A')));
            } else if (c0 == 0xD0 && i + 1 < input.size()) {
                unsigned char c1 = static_cast<unsigned char>(input[i + 1]);
                if (c1 >= 0x90 && c1 <= 0x9F) { out.push_back(static_cast<char>(0xD0)); out.push_back(static_cast<char>(c1 + 0x20)); ++i; }
                else if (c1 >= 0xA0 && c1 <= 0xAF) { out.push_back(static_cast<char>(0xD1)); out.push_back(static_cast<char>(c1 - 0x20)); ++i; }
                else if (c1 == 0x81) { out.push_back(static_cast<char>(0xD1)); out.push_back(static_cast<char>(0x91)); ++i; }
                else out.push_back(static_cast<char>(c0));
            } else {
                out.push_back(static_cast<char>(c0));
            }
        }
        return out;
    }

private:
    static bool compareStr(const std::string& val, FilterOp op, const std::string& target) {
        std::string a = lowerUtf8(val), b = lowerUtf8(target);
        if (op == FilterOp::Equal) return a == b;
        if (op == FilterOp::NotEqual) return a != b;
        return op == FilterOp::Contains && a.find(b) != std::string::npos;
    }

    static bool compareOrd(int cmp, FilterOp op) {
        switch (op) {
            case FilterOp::Equal: return cmp == 0;
            case FilterOp::NotEqual: return cmp != 0;
            case FilterOp::Less: return cmp < 0;
            case FilterOp::LessOrEqual: return cmp <= 0;
            case FilterOp::Greater: return cmp > 0;
            case FilterOp::GreaterOrEqual: return cmp >= 0;
            default: return false;
        }
    }

    static bool matchesCondition(const Audit& audit, const FilterCondition& c, const std::vector<Control>& catalog) {
        switch (c.field) {
            case FilterField::Inn: return compareStr(audit.inn, c.op, c.textValue);
            case FilterField::Company: return compareStr(audit.companyName, c.op, c.textValue);
            case FilterField::Auditor: return compareStr(audit.auditor, c.op, c.textValue);
            case FilterField::StartDate: return compareOrd(audit.startDate.compare(c.textValue), c.op);
            case FilterField::EndDate: return audit.status == Status::Completed && compareOrd(audit.endDate.compare(c.textValue), c.op);
            case FilterField::Status: return compareOrd(static_cast<int>(audit.status) - c.intValue, c.op);
            case FilterField::TotalIndex:
                return audit.status == Status::Completed && compareOrd(report(audit, nullptr, catalog).totalIndexPercent - c.intValue, c.op);
            case FilterField::Rating:
                return audit.status == Status::Completed && compareOrd(static_cast<int>(report(audit, nullptr, catalog).finalRating) - c.intValue, c.op);
            case FilterField::DomainIndex: {
                if (audit.status != Status::Completed || c.domainId < 1 || c.domainId > static_cast<int>(domainCount)) return false;
                auto stats = domainStats(audit, catalog);
                return stats[c.domainId - 1].totalWeight > 0.0 && compareOrd(stats[c.domainId - 1].indexPercent - c.intValue, c.op);
            }
        }
        return false;
    }
};

class CsvReport {
public:
    static bool openFolder(std::string& err) {
        std::error_code ec;
        std::filesystem::path dir("reports");
        std::filesystem::create_directories(dir, ec);
        if (ec) { err = "Ошибка: не удалось создать папку для отчётов."; return false; }
        std::string target = std::filesystem::absolute(dir, ec).string();
        if (ec) target = dir.string();
        const char* targetPath = target.c_str();

        pid_t pid = fork();
        if (pid < 0) { err = "Ошибка: не удалось открыть папку с отчётами."; return false; }
        if (pid == 0) {
            if (fork() == 0) {
                setsid();
                int dn = open("/dev/null", O_RDWR);
                if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
                execlp("xdg-open", "xdg-open", targetPath, static_cast<char*>(nullptr));
                _exit(127);
            }
            _exit(0);
        }
        waitpid(pid, nullptr, 0);
        return true;
    }

    static std::string escape(const std::string& field) {
        std::string safe = field;
        if (!safe.empty()) {
            char c0 = safe[0];
            bool plainNum = (safe == "-");
            if (!plainNum && safe.size() >= 2 && (c0 == '+' || c0 == '-')) {
                plainNum = std::all_of(safe.begin() + 1, safe.end(), [](char ch) { return ch >= '0' && ch <= '9'; });
            }
            if (c0 == '=' || c0 == '@' || c0 == '\t' || c0 == '\r' || ((c0 == '+' || c0 == '-') && !plainNum)) {
                safe.insert(safe.begin(), '\'');
            }
        }
        if (safe.find_first_of(";,\"\r\n") == std::string::npos) return safe;
        std::string out = "\"";
        for (char ch : safe) out += (ch == '"') ? "\"\"" : std::string(1, ch);
        out.push_back('"');
        return out;
    }

    static bool save(const AuditReport& rep, const std::string& fileName, std::string& savedPath,
                     std::string& err, const SavedScan* scan = nullptr) {
        savedPath.clear();
        std::string safeFile;
        if (!Validator::csvName(fileName, safeFile, err)) return false;

        std::error_code ec;
        std::filesystem::path dir("reports");
        std::filesystem::create_directories(dir, ec);
        if (ec) { err = "Ошибка: не удалось создать папку для отчётов."; return false; }
        std::string path = (dir / safeFile).string();

        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) { err = "Ошибка: не удалось создать файл отчёта."; return false; }
        const unsigned char bom[3] = {0xEF, 0xBB, 0xBF};
        out.write(reinterpret_cast<const char*>(bom), 3);

        auto row = [&](const std::string& c1, const std::string& c2, const std::string& c3,
                       const std::string& c4, const std::string& c5, const std::string& c6) {
            out << escape(c1) << ';' << escape(c2) << ';' << escape(c3) << ';'
                << escape(c4) << ';' << escape(c5) << ';' << escape(c6) << "\r\n";
        };
        auto fmtDelta = [](int d) { return (d > 0 ? "+" : "") + std::to_string(d) + "%"; };

        row("Код", "Показатель", "Значение", "Учтено", "Индекс (%)", "Подробности");
        row("АУДИТ", "Организация", rep.audit.companyName, "", "", "ИНН: " + rep.audit.inn);
        row("АУДИТ", "Аудитор", rep.audit.auditor, "", "", rep.audit.comment.empty() ? "" : ("Примечание: " + rep.audit.comment));
        row("АУДИТ", "Период проведения", rep.audit.startDate + " - " + rep.audit.endDate, "", "", "");

        std::string capInfo = rep.ratingCapped
            ? ("Ограничен из-за п. " + rep.capReasonCode) : "";
        row("ИТОГ", "Итоговый результат аудита",
            rep.totalWeight > 0.0 ? Format::ratingUpper(rep.finalRating) : "нет данных",
            std::to_string(rep.scoredCount), rep.totalWeight > 0.0 ? std::to_string(rep.totalIndexPercent) : "", capInfo);
        if (rep.hasPreviousAudit) {
            row("СРАВН", "Предыдущий аудит", "от " + rep.previousAuditDate, "",
                std::to_string(rep.previousTotalIndexPercent), "Изменение общего индекса: " + fmtDelta(rep.totalDeltaPercent));
        }

        row("", "", "", "", "", "");
        row("Код", "Раздел ИБ", "Статус раздела", "Учтено", "Индекс (%)", rep.hasPreviousAudit ? "Сравнение с прошлым аудитом" : "");
        for (size_t i = 0; i < domainCount; ++i) {
            const auto& ds = rep.domains[i];
            std::string cmp;
            if (rep.hasPreviousAudit && ds.hasPreviousIndex) {
                cmp = "Прошлый: " + std::to_string(ds.previousIndexPercent) + "%";
                if (ds.totalWeight > 0.0) cmp += " (" + fmtDelta(ds.deltaPercent) + ")";
            }
            row("Раздел " + std::to_string(i + 1), Format::domainName(ds.domainId),
                ds.totalWeight > 0.0 ? "оценён" : "не оценивался", std::to_string(ds.scoredCount),
                ds.totalWeight > 0.0 ? std::to_string(ds.indexPercent) : "", cmp);
        }
        std::string totalCmp = rep.hasPreviousAudit
            ? ("Прошлый: " + std::to_string(rep.previousTotalIndexPercent) + "% (" + fmtDelta(rep.totalDeltaPercent) + ")") : "";
        row("ИТОГО", "Все разделы", rep.totalWeight > 0.0 ? Format::ratingUpper(rep.finalRating) : "нет данных",
            std::to_string(rep.scoredCount), rep.totalWeight > 0.0 ? std::to_string(rep.totalIndexPercent) : "", totalCmp);

        row("", "", "", "", "", "");
        row("Код", "Выявленные несоответствия", "Оценка", "Важность", "Риск (%)", "Рекомендация");
        if (rep.nonCompliances.empty()) {
            row("-", "Несоответствий не выявлено", "норма", "", "", "");
        } else {
            for (const auto& nc : rep.nonCompliances) {
                int riskPct = static_cast<int>(std::lround((nc.riskPotential / 3.0) * 100.0));
                row("п. " + nc.code, nc.name, Format::answer(nc.answer), std::to_string(nc.weight), std::to_string(riskPct), nc.recommendation);
            }
        }

        if (scan != nullptr) {
            row("", "", "", "", "", "");
            row("Код", "Техническая проверка сервера", "Значение", "", "", "Подробности");
            row("СЕРВЕР", "Режим подключения", scan->connectionMode, "", "", "Дата проверки: " + scan->scannedAt);
            row("СЕРВЕР", "Адрес узла", scan->targetHost, "", "", "ОС: " + scan->osInfo);
            row("СЕРВЕР", "Сетевые порты", "порты: " + scan->openPorts, "", "", scan->summaryText);
        }

        out.flush();
        if (!out.good()) { err = "Ошибка: не удалось записать файл отчёта."; return false; }
        savedPath = path;
        return true;
    }
};
