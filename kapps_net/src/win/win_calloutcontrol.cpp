// Copyright (c) 2026 Private Internet Access, Inc.
//
// This file is part of the Private Internet Access Desktop Client.
//
// The Private Internet Access Desktop Client is free software: you can
// redistribute it and/or modify it under the terms of the GNU General Public
// License as published by the Free Software Foundation, either version 3 of
// the License, or (at your option) any later version.
//
// The Private Internet Access Desktop Client is distributed in the hope that
// it will be useful, but WITHOUT ANY WARRANTY; without even the implied
// warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with the Private Internet Access Desktop Client.  If not, see
// <https://www.gnu.org/licenses/>.

#include "win_calloutcontrol.h"
#include "appidkey.h"
#include "win_crypt.h"
#include <kapps_core/src/logger.h>
#include <kapps_core/src/win/win_error.h>
#include <kapps_core/src/win/win_handle.h>
#include <algorithm>
#include <cstring>
#include <thread>

namespace kapps { namespace net {

namespace
{
    class DriverDevice : public CalloutDevice
    {
    public:
        DriverDevice() : _stop{::CreateEventW(nullptr, TRUE, FALSE, nullptr)} {}
        ~DriverDevice() override {close();}

        bool open(PIA_CONTROL_STATUS &status) override
        {
            close();
            HANDLE device = ::CreateFileW(PIA_CONTROL_WIN32_NAME,
                GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED, nullptr);
            if(device == INVALID_HANDLE_VALUE)
            {
                KAPPS_CORE_INFO() << "Can't open callout driver's control device"
                    << core::WinErrTracer{::GetLastError()};
                return false;
            }
            _device = WinHandle{device};

            DWORD size{0};
            status = {};
            if(!control(IOCTL_PIA_GET_STATUS, nullptr, 0, &status, sizeof(status), size) ||
                size != sizeof(status))
            {
                close();
                return false;
            }
            ::ResetEvent(_stop.get());
            _waitThread = std::thread{[this]{waitUndecided();}};
            return true;
        }

        void close() override
        {
            if(_waitThread.joinable())
            {
                ::SetEvent(_stop.get());
                // It might be opening a file, which can take long on a network
                while(::WaitForSingleObject(_waitThread.native_handle(), 100) == WAIT_TIMEOUT)
                    ::CancelSynchronousIo(_waitThread.native_handle());
                _waitThread.join();
            }
            _device = WinHandle{};
        }

        bool setRules(const std::vector<unsigned char> &rules, UINT64 &generation) override
        {
            PIA_RULES_RESULT result{};
            DWORD size{0};
            if(!control(IOCTL_PIA_SET_RULES, rules.data(), static_cast<DWORD>(rules.size()),
                        &result, sizeof(result), size) || size != sizeof(result))
            {
                return false;
            }
            generation = result.generation;
            return true;
        }

        bool setProcess(const PIA_PROCESS_DECISION &decision) override
        {
            DWORD size{0};
            if(control(IOCTL_PIA_SET_PROCESS, &decision, sizeof(decision), nullptr, 0, size))
                return true;
            const DWORD error{::GetLastError()};
            return error == ERROR_NOT_FOUND || error == ERROR_REVISION_MISMATCH;
        }

        void setUndecidedFunc(UndecidedFunc func) override {_undecided = std::move(func);}

    private:
        // Perform a request.  If stop is given, it cancels the request, and so
        // does the timeout.  That isn't a failure, there's just no data.
        // If it fails, the error is the last error.
        bool control(DWORD code, const void *pIn, DWORD inSize, void *pOut,
                     DWORD outSize, DWORD &size, HANDLE stop = nullptr,
                     DWORD timeout = INFINITE)
        {
            WinHandle done{::CreateEventW(nullptr, TRUE, FALSE, nullptr)};
            if(!done)
                return false;
            OVERLAPPED overlapped{};
            overlapped.hEvent = done.get();
            // (The input isn't modified)
            if(!::DeviceIoControl(_device.get(), code, const_cast<void*>(pIn), inSize,
                                  pOut, outSize, nullptr, &overlapped) &&
                ::GetLastError() != ERROR_IO_PENDING)
            {
                // The process that a request is for often has exited already
                const DWORD error{::GetLastError()};
                if(error != ERROR_NOT_FOUND)
                {
                    KAPPS_CORE_WARNING() << "Callout driver request" << code << "failed"
                        << core::WinErrTracer{error};
                }
                ::SetLastError(error);
                return false;
            }
            bool canceled{false};
            if(stop)
            {
                HANDLE events[]{done.get(), stop};
                if(::WaitForMultipleObjects(2, events, FALSE, timeout) != WAIT_OBJECT_0)
                    canceled = ::CancelIoEx(_device.get(), &overlapped);
            }
            // The buffers are in use until the request completes, even if it was
            // canceled
            if(!::GetOverlappedResult(_device.get(), &overlapped, &size, TRUE))
            {
                const DWORD error{::GetLastError()};
                if(canceled && error == ERROR_OPERATION_ABORTED)
                {
                    size = 0;
                    return true;
                }
                KAPPS_CORE_WARNING() << "Callout driver request" << code << "failed"
                    << core::WinErrTracer{error};
                ::SetLastError(error);
                return false;
            }
            return true;
        }

        void waitUndecided()
        {
            enum : DWORD {CheckAgainMs = 1000, RetryMs = 1000};
            std::vector<PIA_UNDECIDED_PROCESS> processes(64);
            bool checkAgain{false};
            ULONGLONG checkAgainTime{0};
            DWORD retryDelay{0};
            while(::WaitForSingleObject(_stop.get(), retryDelay) == WAIT_TIMEOUT)
            {
                DWORD timeout{INFINITE};
                if(checkAgain)
                {
                    const auto now = ::GetTickCount64();
                    timeout = now < checkAgainTime ? static_cast<DWORD>(checkAgainTime - now) : 0;
                }
                DWORD size{0};
                if(!control(IOCTL_PIA_WAIT_UNDECIDED, nullptr, 0, processes.data(),
                            static_cast<DWORD>(processes.size() * sizeof(processes[0])),
                            size, _stop.get(), timeout))
                {
                    retryDelay = RetryMs;
                    continue;
                }
                retryDelay = 0;
                const bool wasWaiting{checkAgain};
                if(size > 0)
                    checkAgain = _undecided(processes.data(), size / sizeof(processes[0]));
                // Do this even if the driver always has more processes
                if(wasWaiting && ::GetTickCount64() >= checkAgainTime)
                {
                    checkAgain = _undecided(nullptr, 0);
                    checkAgainTime = ::GetTickCount64() + CheckAgainMs;
                }
                else if(!wasWaiting)
                    checkAgainTime = ::GetTickCount64() + CheckAgainMs;
            }
        }

    private:
        UndecidedFunc _undecided;
        WinHandle _stop, _device;
        std::thread _waitThread;
    };

    class SystemProcessInfo : public CalloutProcessInfo
    {
    public:
        bool getImagePath(DWORD pid, UINT64 createTime, std::wstring &path) override
        {
            WinHandle process{::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
            if(!process)
            {
                path.clear();
                return ::GetLastError() == ERROR_INVALID_PARAMETER; // No such process
            }
            FILETIME created, exited, kernel, user;
            if(!::GetProcessTimes(process.get(), &created, &exited, &kernel, &user))
                return false;
            ULARGE_INTEGER actualCreateTime;
            actualCreateTime.LowPart = created.dwLowDateTime;
            actualCreateTime.HighPart = created.dwHighDateTime;
            // The process might exist only because it's still open somewhere, or
            // its ID was reused
            if(exited.dwLowDateTime || exited.dwHighDateTime ||
                actualCreateTime.QuadPart != createTime)
            {
                path.clear();
                return true;
            }

            path.resize(32768);
            DWORD length{static_cast<DWORD>(path.size())};
            if(!::QueryFullProcessImageNameW(process.get(), 0, &path[0], &length))
                return false;
            path.resize(length);
            return true;
        }

        bool getSigners(const std::wstring &path, std::set<std::wstring> &signers) override
        {
            return winGetExecutableSigners(path, signers);
        }
    };
}

CalloutControl::CalloutControl()
    : CalloutControl{std::unique_ptr<CalloutDevice>{new DriverDevice{}},
                     std::unique_ptr<CalloutProcessInfo>{new SystemProcessInfo{}}}
{
}

CalloutControl::CalloutControl(std::unique_ptr<CalloutDevice> pDevice,
                               std::unique_ptr<CalloutProcessInfo> pProcessInfo)
    : _pProcessInfo{std::move(pProcessInfo)}, _generation{0}, _supported{false},
      _active{false}, _pDevice{std::move(pDevice)}
{
    _pDevice->setUndecidedFunc([this](const PIA_UNDECIDED_PROCESS *pProcesses, std::size_t count)
        {return undecided(pProcesses, count);});
}

CalloutControl::~CalloutControl()
{
    disconnect();
}

bool CalloutControl::connect()
{
    if(supported())
        return true;

    // Don't hold the mutex while opening or closing the device, that can wait
    // for undecided().
    PIA_CONTROL_STATUS status{};
    if(!_pDevice->open(status))
        return false;
    const UINT32 neededFlags{PIA_CONTROL_FLAG_TRACKING | PIA_CONTROL_FLAG_PROTECT};
    if(status.version != PIA_CONTROL_VERSION || (status.flags & neededFlags) != neededFlags)
    {
        KAPPS_CORE_WARNING() << "Callout driver can't block processes - version"
            << status.version << "flags" << status.flags;
        _pDevice->close();
        return false;
    }

    std::lock_guard<std::mutex> lock{_mutex};
    _supported = true;
    if(!_rules.empty())
        sendRules();
    return true;
}

void CalloutControl::disconnect()
{
    {
        std::lock_guard<std::mutex> lock{_mutex};
        _supported = _active = false;
    }
    // Nothing else uses the device now
    _pDevice->close();
    // The driver reports these again if it's still tracking them
    _unchecked.clear();
}

void CalloutControl::setRules(const std::unordered_set<std::wstring> &excludedExes,
                              const std::unordered_set<std::wstring> &vpnOnlyExes)
{
    // Different paths can refer to the same file.  This is also sorted, so the
    // same rules always result in the same data.
    std::map<std::wstring, UINT32> types;
    std::map<std::wstring, std::wstring> vpnOnlyPaths;
    auto addRules = [&](const std::unordered_set<std::wstring> &exes, UINT32 type)
    {
        for(const auto &exe : exes)
        {
            AppIdKey appId{exe};
            if(!appId)
                continue;   // Doesn't exist; traced by AppIdKey
            const auto pathSlice = appId.printableString();
            std::wstring path{pathSlice.data(), pathSlice.size()};
            // This keeps the "VPN only" rule if an app has both
            types.emplace(path, type);
            if(type == PIA_RULE_VPN_ONLY)
                vpnOnlyPaths.emplace(exe, path);
        }
    };
    addRules(vpnOnlyExes, PIA_RULE_VPN_ONLY);
    addRules(excludedExes, PIA_RULE_OTHER);

    std::vector<unsigned char> rules(sizeof(PIA_RULES_HEADER) + types.size() * sizeof(PIA_RULE));
    std::map<std::wstring, UINT32> indexes;
    for(const auto &type : types)
    {
        const UINT32 index{static_cast<UINT32>(indexes.size())};
        indexes.emplace(type.first, index);
        PIA_RULE rule{};
        rule.type = type.second;
        rule.pathOffset = static_cast<UINT32>(rules.size());
        rule.pathLength = static_cast<UINT32>(type.first.size() * sizeof(wchar_t));
        std::memcpy(rules.data() + sizeof(PIA_RULES_HEADER) + index * sizeof(rule),
                    &rule, sizeof(rule));
        auto pPath = reinterpret_cast<const unsigned char *>(type.first.data());
        rules.insert(rules.end(), pPath, pPath + rule.pathLength);
    }
    PIA_RULES_HEADER header{};
    header.version = PIA_CONTROL_VERSION;
    header.ruleCount = static_cast<UINT32>(types.size());
    std::memcpy(rules.data(), &header, sizeof(header));

    std::lock_guard<std::mutex> lock{_mutex};
    _vpnOnlyRules.clear();
    for(const auto &path : vpnOnlyPaths)
        _vpnOnlyRules.emplace(path.first, indexes.at(path.second));
    if(_active && rules == _rules)
        return;
    _rules = std::move(rules);
    if(_supported)
        sendRules();
}

void CalloutControl::sendRules()
{
    _active = _pDevice->setRules(_rules, _generation);
    if(_active)
    {
        KAPPS_CORE_INFO() << "Callout driver is using rules" << _generation
            << "with" << _vpnOnlyRules.size() << "VPN only apps";
    }
    else
        KAPPS_CORE_WARNING() << "Callout driver didn't accept the rules";
}

void CalloutControl::addVpnOnlyProcess(const Process &process)
{
    std::lock_guard<std::mutex> lock{_mutex};
    auto itRule = _vpnOnlyRules.find(process.ruleExe);
    if(!_active || itRule == _vpnOnlyRules.end())
        return;
    PIA_PROCESS_DECISION decision{};
    decision.generation = _generation;
    decision.createTime = process.createTime;
    decision.processId = process.pid;
    decision.ruleIndex = itRule->second;
    decision.decision = PIA_DECISION_VPN_ONLY;
    _pDevice->setProcess(decision);
}

bool CalloutControl::supported() const
{
    std::lock_guard<std::mutex> lock{_mutex};
    return _supported;
}

bool CalloutControl::active() const
{
    std::lock_guard<std::mutex> lock{_mutex};
    return _active;
}

const std::set<std::wstring> *CalloutControl::getSigners(const std::wstring &path,
                                                         Signers &known)
{
    auto itKnown = known.find(path);
    if(itKnown == known.end())
    {
        FileSigners signers{};
        signers.readable = _pProcessInfo->getSigners(path, signers.names);
        itKnown = known.emplace(path, std::move(signers)).first;
    }
    return itKnown->second.readable ? &itKnown->second.names : nullptr;
}

bool CalloutControl::undecided(const PIA_UNDECIDED_PROCESS *pProcesses, std::size_t count)
{
    enum {MaxInterval = 60};

    // Apps can start many helpers at once, don't read the same files for each.
    // Don't keep this for longer, apps can be updated.
    Signers known;
    for(std::size_t i=0; i<count; ++i)
    {
        if(!check(pProcesses[i], known))
        {
            KAPPS_CORE_WARNING() << "Can't check PID" << pProcesses[i].processId
                << "(parent" << pProcesses[i].parentProcessId
                << ") yet, until then it can only use the VPN";
            _unchecked.push_back({pProcesses[i], 1, 1});
        }
    }
    if(count == 0)
    {
        auto itEnd = std::remove_if(_unchecked.begin(), _unchecked.end(),
            [&](Unchecked &unchecked)
            {
                if(--unchecked.remaining > 0)
                    return false;
                if(check(unchecked.process, known))
                    return true;
                unchecked.interval = std::min<int>(unchecked.interval * 2, MaxInterval);
                unchecked.remaining = unchecked.interval;
                return false;
            });
        _unchecked.erase(itEnd, _unchecked.end());
    }
    return !_unchecked.empty();
}

bool CalloutControl::check(const PIA_UNDECIDED_PROCESS &process, Signers &known)
{
    std::wstring appExe;
    {
        std::lock_guard<std::mutex> lock{_mutex};
        // If the rules have changed, the driver reports the process again
        if(!_active || process.generation != _generation)
            return true;
        auto itRule = std::find_if(_vpnOnlyRules.begin(), _vpnOnlyRules.end(),
            [&](const auto &rule){return rule.second == process.ruleIndex;});
        if(itRule == _vpnOnlyRules.end())
            return true;
        appExe = itRule->first;
    }

    // Checking signatures can take a while, don't hold the mutex
    std::wstring path;
    if(!_pProcessInfo->getImagePath(process.processId, process.createTime, path))
        return false;
    if(path.empty())
        return true;    // It has exited

    const auto pAppSigners = getSigners(appExe, known);
    if(!pAppSigners)
        return false;
    // Like WinAppTracker, an app without signers never matches anything
    bool belongs{false};
    if(!pAppSigners->empty())
    {
        const auto pSigners = getSigners(path, known);
        if(!pSigners)
            return false;
        belongs = std::any_of(pSigners->begin(), pSigners->end(),
            [&](const auto &signer){return pAppSigners->count(signer) > 0;});
    }

    PIA_PROCESS_DECISION decision{};
    decision.generation = process.generation;
    decision.createTime = process.createTime;
    decision.processId = process.processId;
    decision.ruleIndex = process.ruleIndex;
    decision.decision = belongs ? PIA_DECISION_VPN_ONLY : PIA_DECISION_UNRESTRICTED;

    std::lock_guard<std::mutex> lock{_mutex};
    if(_active && process.generation == _generation)
        return _pDevice->setProcess(decision);
    return true;
}

}}
