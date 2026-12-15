#pragma once

#include "Models.hpp"
#include "Security.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <netdb.h>
#include <poll.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

struct ScanRequest {
    bool useSsh = true;
    std::string host = "127.0.0.1";
    int sshPort = 22;
    std::string username, password, keyPath;
};

class PortScanner {
public:
    static std::vector<PortInfo> scan(const std::string& host, std::string& source, std::string& err, const std::atomic<bool>* cancel = nullptr) {
        std::vector<PortInfo> results;
        addrinfo hints{}, *addrList = nullptr;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host.c_str(), nullptr, &hints, &addrList) != 0 || addrList == nullptr) {
            err = "Ошибка: не удалось определить сетевой адрес сервера.";
            return results;
        }

        addrinfo* chosen = addrList;
        for (addrinfo* p = addrList; p != nullptr; p = p->ai_next) {
            if (p->ai_family == AF_INET) { chosen = p; break; }
        }

        const auto& names = serviceNames();
        results.reserve(65535);
        for (int port = 1; port <= 65535; ++port) {
            const std::string& svc = names[static_cast<size_t>(port)];
            results.push_back({port, svc.empty() ? "-" : svc, false, risk(port)});
        }
        source = "Все TCP-порты (1-65535)";

        size_t batchSize = 512;
        rlimit rl{};
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur > 128) {
            size_t safeMax = static_cast<size_t>(rl.rlim_cur / 2);
            if (safeMax < batchSize) batchSize = safeMax < 64 ? 64 : safeMax;
        }

        for (size_t off = 0; off < results.size(); off += batchSize) {
            if (cancel != nullptr && cancel->load()) { freeaddrinfo(addrList); results.clear(); return results; }
            scanBatch(chosen, results, off, std::min(results.size(), off + batchSize), cancel);
        }
        freeaddrinfo(addrList);

        std::sort(results.begin(), results.end(), [](const PortInfo& a, const PortInfo& b) {
            return a.isOpen != b.isOpen ? a.isOpen : a.port < b.port;
        });
        return results;
    }

    static bool isOpen(const std::vector<PortInfo>& ports, int port) {
        for (const auto& p : ports) {
            if (!p.isOpen) break;
            if (p.port == port) return true;
        }
        return false;
    }

private:
    static int risk(int port) {
        switch (port) {
            case 21: case 23: case 69: case 111: case 135: case 139: case 445:
            case 512: case 513: case 514: case 1433: case 1521: case 2049: case 2375:
            case 3306: case 3389: case 5900: case 5901: case 6379: case 9200: case 11211: case 27017:
                return 2;
            case 22: case 443: case 465: case 587: case 636: case 993: case 995: case 8443:
                return 0;
            default:
                return 1;
        }
    }

    static void parseServicesFile(const char* path, std::array<std::string, 65536>& table) {
        std::ifstream in(path);
        if (!in.is_open()) return;
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '#') continue;
            std::istringstream ls(line);
            std::string name, proto;
            if (!(ls >> name >> proto) || name == "unknown") continue;
            auto slash = proto.find("/tcp");
            if (slash == std::string::npos || slash + 4 != proto.size()) continue;
            try {
                int p = std::stoi(proto.substr(0, slash));
                if (p >= 1 && p <= 65535 && table[static_cast<size_t>(p)].empty()) {
                    table[static_cast<size_t>(p)] = name;
                }
            } catch (...) {}
        }
    }

    static const std::array<std::string, 65536>& serviceNames() {
        static std::mutex mtx;
        static std::array<std::string, 65536> table;
        static bool loaded = false;
        std::lock_guard<std::mutex> lock(mtx);
        if (loaded) return table;

        parseServicesFile("/usr/share/nmap/nmap-services", table);
        parseServicesFile("/etc/services", table);
        for (auto [p, nm] : std::vector<std::pair<int, const char*>>{
                 {21, "ftp"}, {22, "ssh"}, {23, "telnet"}, {25, "smtp"}, {53, "domain"},
                 {80, "http"}, {110, "pop3"}, {143, "imap"}, {443, "https"}, {445, "microsoft-ds"},
                 {3306, "mysql"}, {3389, "ms-wbt-server"}, {5432, "postgresql"}, {6379, "redis"},
                 {8080, "http-proxy"}, {8443, "https-alt"}, {27017, "mongod"}}) {
            if (table[static_cast<size_t>(p)].empty()) table[static_cast<size_t>(p)] = nm;
        }
        loaded = true;
        return table;
    }

    static void scanBatch(const addrinfo* chosen, std::vector<PortInfo>& results, size_t start, size_t end, const std::atomic<bool>* cancel = nullptr) {
        std::vector<std::pair<int, size_t>> pending;
        pending.reserve(end - start);
        for (size_t i = start; i < end; ++i) {
            int fd = socket(chosen->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, chosen->ai_protocol);
            if (fd < 0) continue;
            sockaddr_storage addr{};
            std::memcpy(&addr, chosen->ai_addr, chosen->ai_addrlen);
            if (chosen->ai_family == AF_INET) reinterpret_cast<sockaddr_in*>(&addr)->sin_port = htons(results[i].port);
            else if (chosen->ai_family == AF_INET6) reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port = htons(results[i].port);
            else { close(fd); continue; }

            if (connect(fd, reinterpret_cast<sockaddr*>(&addr), chosen->ai_addrlen) == 0) { results[i].isOpen = true; close(fd); }
            else if (errno == EINPROGRESS) pending.push_back({fd, i});
            else close(fd);
        }

        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
        std::vector<pollfd> pfds;
        while (!pending.empty() && std::chrono::steady_clock::now() < deadline) {
            if (cancel != nullptr && cancel->load()) break;
            int waitMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count());
            pfds.clear();
            pfds.reserve(pending.size());
            for (const auto& p : pending) pfds.push_back({p.first, POLLOUT, 0});
            int rc = poll(pfds.data(), pfds.size(), waitMs < 1 ? 1 : (waitMs > 50 ? 50 : waitMs));
            if (rc < 0) { if (errno == EINTR) continue; break; }
            if (rc == 0) continue;

            std::vector<std::pair<int, size_t>> next;
            for (size_t i = 0; i < pending.size(); ++i) {
                if (pfds[i].revents != 0) {
                    int soErr = 0;
                    socklen_t len = sizeof(soErr);
                    if (getsockopt(pending[i].first, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0) {
                        results[pending[i].second].isOpen = true;
                    }
                    close(pending[i].first);
                } else {
                    next.push_back(pending[i]);
                }
            }
            pending = std::move(next);
        }
        for (const auto& p : pending) close(p.first);
    }
};

class ServerScanner {
public:
    static std::string timestamp() {
        std::time_t now = std::time(nullptr);
        std::tm lt{};
        localtime_r(&now, &lt);
        char buf[80];
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                      lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec);
        return buf;
    }

    static bool validateHost(const std::string& host, std::string& err) {
        std::string h = Validator::trim(host);
        if (h.empty() || h.size() > 120 || h[0] == '-') { err = "Ошибка: укажите корректный адрес сервера."; return false; }
        for (char c : h) {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':';
            if (!ok) { err = "Ошибка: адрес сервера содержит недопустимые символы."; return false; }
        }
        return true;
    }

    static bool validateUsername(const std::string& username, std::string& err) {
        std::string u = Validator::trim(username);
        if (u.empty() || u.size() > 64 || u[0] == '-') { err = "Ошибка: укажите корректное имя пользователя сервера."; return false; }
        for (char c : u) {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
            if (!ok) { err = "Ошибка: имя пользователя сервера содержит недопустимые символы."; return false; }
        }
        return true;
    }

    static bool validateKeyPath(const std::string& keyPath, std::string& err) {
        std::string p = Validator::trim(keyPath);
        if (p.empty()) return true;
        if (p.size() > 240 || p[0] == '-') { err = "Ошибка: некорректный путь к файлу ключа."; return false; }
        for (unsigned char c : p) {
            if (c < 0x20 || c == 0x7F) {
                err = "Ошибка: путь к файлу ключа содержит недопустимые символы.";
                return false;
            }
        }
        std::error_code ec;
        if (!std::filesystem::is_regular_file(p, ec)) {
            err = "Ошибка: указанный файл SSH-ключа не найден.";
            return false;
        }
        return true;
    }

    static ScanResult scan(const ScanRequest& req, const std::atomic<bool>* cancel = nullptr) {
        ScanResult result;
        result.scannedAt = timestamp();
        result.targetHost = Validator::trim(req.host);
        result.connectionMode = req.useSsh ? "SSH" : "Локальный компьютер";

        if (!validateHost(result.targetHost, result.errorMessage)) return result;
        if (req.useSsh) {
            if (req.sshPort < 1 || req.sshPort > 65535) { result.errorMessage = "Ошибка: порт должен быть от 1 до 65535."; return result; }
            if (!validateUsername(req.username, result.errorMessage) || !validateKeyPath(req.keyPath, result.errorMessage)) return result;
        }

        std::string script = buildProbeBatch();
        std::vector<std::string> args = req.useSsh
            ? buildSshArgs(result.targetHost, req.sshPort, Validator::trim(req.username),
                           !req.password.empty(), Validator::trim(req.keyPath), script)
            : std::vector<std::string>{"/bin/sh", "-c", script};

        std::string stdoutText, stderrText;
        int exitCode = -1;
        bool timedOut = false;
        if (!execCommand(args, req.useSsh ? req.password : "", req.useSsh ? 14000 : 8000,
                         stdoutText, stderrText, exitCode, timedOut, result.errorMessage, cancel)) {
            return result;
        }
        if (cancel != nullptr && cancel->load()) { result.errorMessage = "Проверка отменена."; return result; }
        if (timedOut) { result.errorMessage = "Ошибка: превышено время ожидания ответа от сервера."; return result; }
        if (exitCode != 0 && stdoutText.find("@os\n") == std::string::npos) {
            result.errorMessage = classifySshError(exitCode, stderrText);
            return result;
        }

        auto data = parseSections(stdoutText);
        if (data.empty()) { result.errorMessage = "Ошибка: сервер не вернул данные системной диагностики."; return result; }

        std::string portErr;
        result.ports = PortScanner::scan(result.targetHost, result.portListSource, portErr, cancel);
        if (cancel != nullptr && cancel->load()) { result.errorMessage = "Проверка отменена."; return result; }
        if (!portErr.empty()) { result.errorMessage = portErr; return result; }

        evaluateHost(data, result);
        result.success = true;
        return result;
    }

private:
    using Sections = std::map<std::string, std::vector<std::string>>;

    static std::string buildProbeBatch() {
        struct Probe { const char* name; const char* cmd; };
        static constexpr Probe probes[] = {
            {"os",        "cat /etc/os-release"},
            {"kernel",    "uname -r"},
            {"pwquality", "cat /etc/security/pwquality.conf"},
            {"loginDefs", "cat /etc/login.defs"},
            {"passwd",    "cat /etc/passwd"},
            {"group",     "cat /etc/group"},
            {"sudoers",   "cat /etc/sudoers /etc/sudoers.d/*"},
            {"lastlog",   "lastlog -b 90"},
            {"lastlog2",  "lastlog2"},
            {"sshd",      "for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do [ -r \"$f\" ] && echo \"#FILE\" && cat \"$f\"; done"},
            {"aslr",      "cat /proc/sys/kernel/randomize_va_space"},
            {"dmesg",     "cat /proc/sys/kernel/dmesg_restrict"},
            {"syn",       "cat /proc/sys/net/ipv4/tcp_syncookies"},
            {"tcp",       "cat /proc/net/tcp /proc/net/tcp6"},
            {"crypt",     "cat /sys/block/dm-*/dm/uuid; lsblk -rn -o TYPE,FSTYPE"},
            {"services",  "systemctl is-active nftables ufw firewalld iptables systemd-journald rsyslog syslog-ng auditd systemd-timesyncd chronyd ntpd openntpd"},
            {"journal",   "test -d /var/log/journal && echo 1"},
            {"ntp",       "timedatectl show -p NTPSynchronized --value"}
        };
        std::string out = "LC_ALL=C; export LC_ALL; ";
        for (const auto& p : probes) {
            out += "echo @";
            out += p.name;
            out += "; ";
            out += p.cmd;
            out += " 2>/dev/null; ";
        }
        return out;
    }

    static std::vector<std::string> buildSshArgs(const std::string& host, int port, const std::string& user,
                                                 bool withPass, const std::string& keyPath, const std::string& script) {
        std::vector<std::string> args = {
            "ssh", "-o", "ConnectTimeout=6", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "LogLevel=ERROR", "-p", std::to_string(port)
        };
        if (!keyPath.empty()) {
            args.insert(args.end(), {"-i", keyPath, "-o", "IdentitiesOnly=yes"});
            if (withPass) args.insert(args.end(), {"-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1"});
            else args.insert(args.end(), {"-o", "BatchMode=yes", "-o", "NumberOfPasswordPrompts=0"});
        } else if (withPass) {
            args.insert(args.end(), {"-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
                                     "-o", "PreferredAuthentications=keyboard-interactive,password", "-o", "NumberOfPasswordPrompts=1"});
        } else {
            args.insert(args.end(), {"-o", "BatchMode=yes", "-o", "NumberOfPasswordPrompts=0"});
        }
        args.push_back("--");
        args.push_back(user + "@" + host);
        args.push_back("sh -c '" + script + "'");
        return args;
    }

    static bool execCommand(const std::vector<std::string>& args, const std::string& password, int timeoutMs,
                            std::string& stdoutText, std::string& stderrText, int& exitCode, bool& timedOut, std::string& err,
                            const std::atomic<bool>* cancel = nullptr) {
        int outPipe[2] = {-1, -1};
        int errPipe[2] = {-1, -1};
        int ptyFd = -1;
        auto closeAll = [&]() {
            if (outPipe[0] >= 0) close(outPipe[0]);
            if (outPipe[1] >= 0) close(outPipe[1]);
            if (errPipe[0] >= 0) close(errPipe[0]);
            if (errPipe[1] >= 0) close(errPipe[1]);
            if (ptyFd >= 0) close(ptyFd);
        };

        if (pipe(outPipe) != 0 || pipe(errPipe) != 0) {
            closeAll();
            err = "Ошибка: не удалось создать каналы обмена с процессом.";
            return false;
        }
        std::string slavePath;
        if (!password.empty()) {
            ptyFd = posix_openpt(O_RDWR | O_NOCTTY);
            const char* name = (ptyFd >= 0 && grantpt(ptyFd) == 0 && unlockpt(ptyFd) == 0) ? ptsname(ptyFd) : nullptr;
            if (name == nullptr) {
                closeAll();
                err = "Ошибка: не удалось открыть псевдотерминал для ввода пароля.";
                return false;
            }
            slavePath = name;
            fcntl(ptyFd, F_SETFL, fcntl(ptyFd, F_GETFL, 0) | O_NONBLOCK);
        }

        std::vector<char*> argv;
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        const char* slavePtr = slavePath.empty() ? nullptr : slavePath.c_str();

        pid_t pid = fork();
        if (pid < 0) {
            closeAll();
            err = "Ошибка: не удалось запустить процесс проверки.";
            return false;
        }
        if (pid == 0) {
            close(outPipe[0]); close(errPipe[0]);
            if (ptyFd >= 0 && slavePtr != nullptr) {
                close(ptyFd);
                setsid();
                int sfd = open(slavePtr, O_RDWR);
                if (sfd >= 0) { ioctl(sfd, TIOCSCTTY, 0); dup2(sfd, 0); if (sfd > 2) close(sfd); }
            } else {
                int dn = open("/dev/null", O_RDONLY);
                if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
            }
            dup2(outPipe[1], 1); dup2(errPipe[1], 2);
            close(outPipe[1]); close(errPipe[1]);
            execvp(argv[0], argv.data());
            _exit(127);
        }

        close(outPipe[1]); close(errPipe[1]);
        fcntl(outPipe[0], F_SETFL, fcntl(outPipe[0], F_GETFL, 0) | O_NONBLOCK);
        fcntl(errPipe[0], F_SETFL, fcntl(errPipe[0], F_GETFL, 0) | O_NONBLOCK);

        bool outOpen = true, errOpen = true, ptyOpen = (ptyFd >= 0), passSent = false, hostSent = false, reaped = false;
        int waitStatus = 0;
        std::string ptyBuf;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

        auto drain = [](int fd, std::string& dst, size_t cap, bool& openFlag) {
            char buf[4096];
            while (true) {
                ssize_t n = read(fd, buf, sizeof(buf));
                if (n > 0) { if (dst.size() < cap) dst.append(buf, std::min(static_cast<size_t>(n), cap - dst.size())); }
                else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) { openFlag = false; break; }
                else break;
            }
        };

        while (outOpen || errOpen) {
            if (cancel != nullptr && cancel->load()) break;
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) { timedOut = true; break; }
            int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

            std::vector<pollfd> pfds;
            int outIdx = -1, errIdx = -1, ptyIdx = -1;
            if (outOpen) { outIdx = static_cast<int>(pfds.size()); pfds.push_back({outPipe[0], POLLIN, 0}); }
            if (errOpen) { errIdx = static_cast<int>(pfds.size()); pfds.push_back({errPipe[0], POLLIN, 0}); }
            if (ptyOpen) { ptyIdx = static_cast<int>(pfds.size()); pfds.push_back({ptyFd, POLLIN, 0}); }

            int rc = poll(pfds.data(), pfds.size(), rem < 150 ? rem : 150);
            if (rc < 0) { if (errno == EINTR) continue; break; }
            if (outIdx >= 0 && pfds[outIdx].revents) drain(outPipe[0], stdoutText, 524288, outOpen);
            if (errIdx >= 0 && pfds[errIdx].revents) drain(errPipe[0], stderrText, 65536, errOpen);
            if (ptyIdx >= 0 && pfds[ptyIdx].revents) {
                drain(ptyFd, ptyBuf, 8192, ptyOpen);
                std::string low = Validator::lowerAscii(ptyBuf);
                if (!hostSent && low.find("continue connecting") != std::string::npos) {
                    (void)write(ptyFd, "yes\n", 4); hostSent = true; ptyBuf.clear();
                } else if (!passSent && (low.find("password") != std::string::npos || low.find("passphrase") != std::string::npos)) {
                    std::string line = password + "\n";
                    (void)write(ptyFd, line.data(), line.size());
                    Password::wipe(line.data(), line.size());
                    passSent = true; ptyBuf.clear();
                }
            }
            if (!reaped && waitpid(pid, &waitStatus, WNOHANG) == pid) {
                reaped = true;
                drain(outPipe[0], stdoutText, 524288, outOpen);
                drain(errPipe[0], stderrText, 65536, errOpen);
                break;
            }
        }
        if ((timedOut || (cancel != nullptr && cancel->load())) && !reaped) kill(pid, SIGKILL);
        if (!reaped) waitpid(pid, &waitStatus, 0);
        close(outPipe[0]); close(errPipe[0]);
        if (ptyFd >= 0) close(ptyFd);
        exitCode = WIFEXITED(waitStatus) ? WEXITSTATUS(waitStatus) : -1;
        return true;
    }

    static Sections parseSections(const std::string& output) {
        Sections sections;
        std::istringstream in(output);
        std::string line, current;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.size() > 1 && line[0] == '@' && line.find(' ') == std::string::npos) {
                current = line.substr(1);
                sections[current];
                continue;
            }
            if (!current.empty()) sections[current].push_back(line);
        }
        return sections;
    }

    static std::vector<std::string> split(const std::string& text, char delim) {
        std::vector<std::string> parts;
        size_t pos = 0;
        while (pos <= text.size()) {
            size_t next = text.find(delim, pos);
            parts.push_back(next == std::string::npos ? text.substr(pos) : text.substr(pos, next - pos));
            if (next == std::string::npos) break;
            pos = next + 1;
        }
        return parts;
    }

    static int firstInt(const Sections& sections, const std::string& key, int fallback = -1) {
        auto it = sections.find(key);
        if (it == sections.end() || it->second.empty()) return fallback;
        try { return std::stoi(Validator::trim(it->second[0])); } catch (...) { return fallback; }
    }

    static bool endsWith(const std::string& text, const std::string& suffix) {
        return text.size() >= suffix.size() && text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
    }

    static void evaluateHost(const Sections& sections, ScanResult& out) {
        auto get = [&](const std::string& key) -> const std::vector<std::string>& {
            static const std::vector<std::string> empty;
            auto it = sections.find(key);
            return it != sections.end() ? it->second : empty;
        };

        std::string osName;
        for (const auto& line : get("os")) {
            if (line.rfind("PRETTY_NAME=", 0) == 0) {
                osName = line.substr(12);
                if (osName.size() >= 2 && osName.front() == '"' && osName.back() == '"') osName = osName.substr(1, osName.size() - 2);
                break;
            }
        }
        std::string kernel = get("kernel").empty() ? "" : Validator::trim(get("kernel")[0]);
        out.osInfo = osName.empty() && kernel.empty() ? "Не определена" : (kernel.empty() ? osName : osName + " (" + kernel + ")");
        if (out.osInfo.size() > 200) {
            size_t cut = 200;
            while (cut > 0 && (static_cast<unsigned char>(out.osInfo[cut]) & 0xC0) == 0x80) --cut;
            out.osInfo.resize(cut);
        }

        int openCount = 0, highRisk = 0;
        std::string openStr;
        for (const auto& p : out.ports) {
            if (!p.isOpen) break;
            ++openCount;
            if (p.riskLevel == 2) ++highRisk;
            if (openCount <= 30) {
                if (!openStr.empty()) openStr += ", ";
                openStr += std::to_string(p.port);
            }
        }
        if (openCount > 30) openStr += " и ещё " + std::to_string(openCount - 30);
        out.openPortsSummary = openStr.empty() ? "открытых портов не найдено" : openStr;

        int minLen = 0, complexity = 0, maxDays = 99999;
        for (const auto& line : get("pwquality")) {
            std::string trimmed = Validator::trim(line);
            if (trimmed.empty() || trimmed[0] == '#') continue;
            auto eq = trimmed.find('=');
            if (eq == std::string::npos) continue;
            std::string key = Validator::lowerAscii(Validator::trim(trimmed.substr(0, eq)));
            if (key == "minlen") { try { int val = std::stoi(Validator::trim(trimmed.substr(eq + 1))); if (val > 0) minLen = val; } catch (...) {} }
            else if (key == "minclass" || key == "dcredit" || key == "ucredit" || key == "lcredit" || key == "ocredit") ++complexity;
        }
        for (const auto& line : get("loginDefs")) {
            std::string trimmed = Validator::trim(line);
            if (trimmed.empty() || trimmed[0] == '#') continue;
            std::istringstream ls(trimmed);
            std::string key, val;
            if (!(ls >> key >> val)) continue;
            try {
                if (key == "PASS_MIN_LEN" && minLen == 0) minLen = std::stoi(val);
                else if (key == "PASS_MAX_DAYS") maxDays = std::stoi(val);
            } catch (...) {}
        }
        out.checks.push_back({"2.1", "Политика паролей пользователей",
            "Мин. длина: " + (minLen > 0 ? std::to_string(minLen) + " знаков" : "не задана") +
            "; правил сложности: " + std::to_string(complexity) +
            "; срок: " + (maxDays < 99999 ? std::to_string(maxDays) + " дн." : "не ограничен"),
            (minLen >= 12 && (complexity > 0 || maxDays <= 90)) ? Answer::Yes : (minLen >= 8 ? Answer::Partial : Answer::No)});

        int uid0Count = 0, shellUsers = 0, serviceShells = 0;
        std::set<std::string> regularUsers, adminUsers;
        for (const auto& line : get("passwd")) {
            auto parts = split(line, ':');
            if (parts.size() < 7) continue;
            int uid = -1;
            try { uid = std::stoi(parts[2]); } catch (...) { continue; }
            bool noLogin = parts[6].empty() || endsWith(parts[6], "nologin") || endsWith(parts[6], "false");
            if (uid == 0) ++uid0Count;
            else if (uid > 0 && uid < 1000 && !noLogin && !endsWith(parts[6], "sync") && !endsWith(parts[6], "halt") && !endsWith(parts[6], "shutdown")) ++serviceShells;
            else if (uid >= 1000 && uid < 65534 && !noLogin) { ++shellUsers; regularUsers.insert(parts[0]); }
        }
        for (const auto& line : get("group")) {
            auto parts = split(line, ':');
            if (parts.size() < 4 || (parts[0] != "wheel" && parts[0] != "sudo" && parts[0] != "admin")) continue;
            for (const auto& member : split(parts[3], ',')) { if (!member.empty()) adminUsers.insert(member); }
        }
        const auto& sudoers = get("sudoers");
        int sudoNoPass = 0;
        for (const auto& line : sudoers) {
            std::string trimmed = Validator::trim(line);
            if (trimmed.empty() || trimmed[0] == '#') continue;
            auto pos = trimmed.find("NOPASSWD:");
            if (pos != std::string::npos && Validator::trim(trimmed.substr(pos + 9)).rfind("ALL", 0) == 0) ++sudoNoPass;
        }
        out.checks.push_back({"2.2", "Ограничение и разделение привилегированных учётных записей",
            "UID 0: " + std::to_string(uid0Count) + "; админ-группы: " + std::to_string(adminUsers.size()) +
            "; обычных пользователей: " + std::to_string(shellUsers) +
            (!sudoers.empty() ? ("; sudo NOPASSWD ALL: " + std::to_string(sudoNoPass)) : "; sudoers недоступен"),
            (uid0Count != 1 || sudoNoPass > 0) ? Answer::No : (adminUsers.size() <= 2 ? Answer::Yes : Answer::Partial)});

        const auto& lastlog = get("lastlog");
        const auto& lastlog2 = get("lastlog2");
        bool hasLastlog = !lastlog.empty() || !lastlog2.empty();
        int inactiveUsers = 0;
        const auto& lastlogLines = !lastlog.empty() ? lastlog : lastlog2;
        for (size_t i = 1; i < lastlogLines.size(); ++i) {
            std::istringstream ls(lastlogLines[i]);
            std::string user;
            if (!(ls >> user) || regularUsers.count(user) == 0) continue;
            if (!lastlog.empty() || lastlogLines[i].find("Never logged in") != std::string::npos) ++inactiveUsers;
        }
        out.checks.push_back({"2.3", "Пересмотр прав доступа",
            "Сервисных учёток с оболочкой входа: " + std::to_string(serviceShells) +
            (hasLastlog ? ("; неактивных > 90 дн.: " + std::to_string(inactiveUsers)) : "; lastlog недоступен"),
            (serviceShells > 0 || inactiveUsers > 2) ? Answer::No : ((hasLastlog && inactiveUsers == 0) ? Answer::Yes : Answer::Partial)});

        const auto& services = get("services");
        auto serviceActive = [&](size_t idx) { return idx < services.size() && Validator::trim(services[idx]) == "active"; };
        bool hasFirewall = serviceActive(0) || serviceActive(1) || serviceActive(2) || serviceActive(3);
        out.checks.push_back({"3.1", "Межсетевое экранирование периметра",
            std::string(hasFirewall ? "Межсетевой экран активен" : "Служба межсетевого экрана не обнаружена") +
            "; открыто портов: " + std::to_string(openCount) + " (критичных: " + std::to_string(highRisk) + ")",
            (hasFirewall && highRisk == 0) ? Answer::Yes : ((hasFirewall || highRisk == 0) ? Answer::Partial : Answer::No)});

        const auto& sshLines = get("sshd");
        std::string sshRoot = "default", sshPass = "default";
        bool inMatch = false;
        for (const auto& line : sshLines) {
            std::string trimmed = Validator::trim(line);
            if (trimmed == "#FILE") { inMatch = false; continue; }
            if (trimmed.empty() || trimmed[0] == '#' || inMatch) continue;
            for (char& ch : trimmed) { if (ch == '=') ch = ' '; }
            std::istringstream ls(trimmed);
            std::string key, val;
            if (!(ls >> key >> val)) continue;
            key = Validator::lowerAscii(key);
            val = Validator::lowerAscii(val);
            if (key == "match") inMatch = true;
            else if (key == "permitrootlogin" && sshRoot == "default") sshRoot = val;
            else if (key == "passwordauthentication" && sshPass == "default") sshPass = val;
        }
        bool unsafeRemote = PortScanner::isOpen(out.ports, 21) || PortScanner::isOpen(out.ports, 23) || PortScanner::isOpen(out.ports, 3389);
        bool rootSafe = (sshRoot == "no" || sshRoot == "prohibit-password" || sshRoot == "without-password");
        std::string sshInfo = !sshLines.empty()
            ? ("Вход root по SSH: " + std::string(sshRoot == "no" ? "запрещён" : (rootSafe ? "только по ключу" : (sshRoot == "yes" ? "разрешён" : "по умолчанию"))) +
               "; вход по паролю: " + std::string(sshPass == "no" ? "отключён" : (sshPass == "yes" ? "разрешён" : "по умолчанию")))
            : "Файл /etc/ssh/sshd_config недоступен";
        out.checks.push_back({"3.3", "Шифрованный канал удалённого доступа (VPN / SSH)",
            sshInfo + (unsafeRemote ? "; открыты FTP/Telnet/RDP" : "; FTP, Telnet и RDP закрыты"),
            (unsafeRemote || sshRoot == "yes") ? Answer::No : (!sshLines.empty() && rootSafe && sshPass == "no" ? Answer::Yes : Answer::Partial)});

        int aslr = firstInt(sections, "aslr"), dmesg = firstInt(sections, "dmesg"), syn = firstInt(sections, "syn"), listenTcp = 0;
        for (const auto& line : get("tcp")) {
            std::istringstream ls(line);
            std::string slot, localAddr, remAddr, state;
            if (ls >> slot >> localAddr >> remAddr >> state && state == "0A") ++listenTcp;
        }
        out.checks.push_back({"4.3", "Контроль установки стороннего ПО и базовая безопасная настройка ОС",
            std::string("ASLR: ") + (aslr < 0 ? "н/д" : (aslr >= 2 ? "вкл." : "ослаблен")) +
            "; SYN cookies: " + (syn < 0 ? "н/д" : (syn > 0 ? "вкл." : "выкл.")) +
            "; dmesg_restrict: " + (dmesg < 0 ? "н/д" : (dmesg > 0 ? "вкл." : "выкл.")) +
            "; TCP-сокетов: " + std::to_string(listenTcp),
            (aslr >= 2 && syn > 0 && dmesg > 0) ? Answer::Yes : ((aslr >= 2 && (syn > 0 || dmesg > 0)) ? Answer::Partial : Answer::No)});

        int encryptedDisks = 0;
        for (const auto& line : get("crypt")) {
            std::string low = Validator::lowerAscii(line);
            if (low.find("crypt") != std::string::npos || low.find("luks") != std::string::npos) ++encryptedDisks;
        }
        out.checks.push_back({"4.4", "Шифрование дисков мобильных и удалённых рабочих станций",
            encryptedDisks > 0 ? ("Зашифрованных разделов (LUKS/dm-crypt): " + std::to_string(encryptedDisks)) : "Зашифрованные разделы (LUKS/dm-crypt) не обнаружены",
            encryptedDisks > 0 ? Answer::Yes : Answer::No});

        bool hasJournald = serviceActive(4);
        bool hasSyslog = serviceActive(5) || serviceActive(6);
        bool hasAuditd = serviceActive(7);
        bool hasJournalDir = !get("journal").empty();
        out.checks.push_back({"5.1", "Регистрация событий безопасности на серверах и в домене",
            std::string("systemd-journald: ") + (hasJournald ? "активен" : "нет") +
            "; /var/log/journal: " + (hasJournalDir ? "да" : "нет") + "; auditd: " + (hasAuditd ? "активен" : "нет"),
            ((hasJournald || hasSyslog) && (hasAuditd || hasJournalDir)) ? Answer::Yes
                : ((hasJournald || hasSyslog || hasJournalDir) ? Answer::Partial : Answer::No)});

        bool hasNtp = serviceActive(8) || serviceActive(9) || serviceActive(10) || serviceActive(11) ||
                      (!get("ntp").empty() && Validator::trim(get("ntp")[0]) == "yes");
        out.checks.push_back({"5.3", "Синхронизация системного времени (NTP)",
            hasNtp ? "Синхронизация времени (NTP) активна" : "Синхронизация времени (NTP) не подтверждена",
            hasNtp ? Answer::Yes : Answer::No});

        int yesCount = 0, partialCount = 0, noCount = 0;
        for (const auto& c : out.checks) {
            if (c.suggestedAnswer == Answer::Yes) ++yesCount;
            else if (c.suggestedAnswer == Answer::Partial) ++partialCount;
            else if (c.suggestedAnswer == Answer::No) ++noCount;
        }
        out.protocolSummary = "Проверено технических требований: " + std::to_string(out.checks.size()) +
                              " (выполнено: " + std::to_string(yesCount) + ", частично: " + std::to_string(partialCount) +
                              ", не реализовано: " + std::to_string(noCount) + "); открыто портов: " + std::to_string(openCount);
    }

    static std::string classifySshError(int exitCode, const std::string& msg) {
        if (exitCode == 127) return "Ошибка: не найден клиент SSH.";
        std::string s = Validator::lowerAscii(msg);
        if (s.find("permission denied") != std::string::npos || s.find("authentication failed") != std::string::npos)
            return "Ошибка: сервер отклонил имя пользователя, пароль или ключ доступа.";
        if (s.find("connection refused") != std::string::npos)
            return "Ошибка: сервер отклонил подключение. Проверьте службу SSH и порт.";
        if (s.find("could not resolve") != std::string::npos || s.find("name or service not known") != std::string::npos)
            return "Ошибка: не удалось определить адрес сервера.";
        if (s.find("no route to host") != std::string::npos || s.find("unreachable") != std::string::npos || s.find("timed out") != std::string::npos)
            return "Ошибка: сервер недоступен по сети или не отвечает.";
        return "Ошибка: не удалось подключиться к серверу для выполнения проверки.";
    }
};
