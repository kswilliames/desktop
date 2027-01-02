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

#pragma once
#include <kapps_core/src/winapi.h>
#include <winioctl.h>
#include "PiaWfpControl.h"
#include <kapps_net/net.h>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

namespace kapps { namespace net {

// The callout driver's control device.  Older drivers don't have one.
class KAPPS_NET_EXPORT CalloutDevice
{
public:
    // Called with undecided processes.  Returns whether to call it again in about
    // a second, even if there are no more processes then (count is 0).
    using UndecidedFunc = std::function<bool(const PIA_UNDECIDED_PROCESS *pProcesses,
                                             std::size_t count)>;

    virtual ~CalloutDevice() = default;

    // Open the device and get its status.  Returns false if it isn't there.
    virtual bool open(PIA_CONTROL_STATUS &status) = 0;
    // Close the device.  The driver can't be unloaded while it's open.
    virtual void close() = 0;
    // Set the rules (a PIA_RULES_HEADER with its data), and get their generation
    virtual bool setRules(const std::vector<unsigned char> &rules, UINT64 &generation) = 0;
    // Returns false if it should be sent again.  (Not if the process has exited or
    // the rules have changed.)
    virtual bool setProcess(const PIA_PROCESS_DECISION &decision) = 0;
    // func is called (on any one thread) while the device is open.  Set this
    // once, before opening the device.
    virtual void setUndecidedFunc(UndecidedFunc func) = 0;
};

// Information that CalloutControl needs about processes and executables
class KAPPS_NET_EXPORT CalloutProcessInfo
{
public:
    virtual ~CalloutProcessInfo() = default;
    // Get a process's executable, which is empty if the process has exited.
    // Returns false if that can't be determined now.
    virtual bool getImagePath(DWORD pid, UINT64 createTime, std::wstring &path) = 0;
    // Get an executable's signers, which may be none.  Returns false if the file
    // can't be read.
    virtual bool getSigners(const std::wstring &path, std::set<std::wstring> &signers) = 0;
};

// Tells the callout driver which apps may only use the VPN.
//
// The driver puts a new process that was started by one of these apps under the
// same restriction before the process can run.  Then it asks us whether the
// process really belongs to the app, which is decided like WinAppTracker does -
// it does if they have a signer in common.  Until we answer (or if we never do)
// the process can only use the VPN.  If we can't tell, we check again later.
//
// connect(), disconnect() and setRules() must be called on one thread.
class KAPPS_NET_EXPORT CalloutControl
{
public:
    // Process that's known to belong to an app
    struct Process
    {
        DWORD pid;
        UINT64 createTime;
        std::wstring ruleExe;
    };

public:
    // Uses the actual driver
    CalloutControl();
    CalloutControl(std::unique_ptr<CalloutDevice> pDevice,
                   std::unique_ptr<CalloutProcessInfo> pProcessInfo);
    ~CalloutControl();

public:
    // The driver has been started.  Returns whether it can block processes.
    bool connect();
    // Close the device, so the driver can be stopped.
    void disconnect();

    void setRules(const std::unordered_set<std::wstring> &excludedExes,
                  const std::unordered_set<std::wstring> &vpnOnlyExes);
    // Add a process that the driver might not know, because it was started
    // before the driver or the rules.
    void addVpnOnlyProcess(const Process &process);

    // Whether the driver has the callouts for restricted processes
    bool supported() const;
    // Whether the driver is enforcing the current rules
    bool active() const;

private:
    // Process that couldn't be checked because a file couldn't be read
    struct Unchecked
    {
        PIA_UNDECIDED_PROCESS process;
        int interval, remaining;    // About a second each
    };
    // Signers that were already read, by path
    struct FileSigners {bool readable; std::set<std::wstring> names;};
    using Signers = std::map<std::wstring, FileSigners>;

private:
    void sendRules();
    const std::set<std::wstring> *getSigners(const std::wstring &path, Signers &known);
    bool undecided(const PIA_UNDECIDED_PROCESS *pProcesses, std::size_t count);
    // Returns false if it has to be checked again
    bool check(const PIA_UNDECIDED_PROCESS &process, Signers &known);

private:
    mutable std::mutex _mutex;
    const std::unique_ptr<CalloutProcessInfo> _pProcessInfo;
    // The rules as they're sent to the driver; empty if they were never set
    std::vector<unsigned char> _rules;
    // Index in _rules of each "VPN only" executable
    std::map<std::wstring, UINT32> _vpnOnlyRules;
    UINT64 _generation;
    bool _supported, _active;
    // Only used by undecided(), or while the device is closed
    std::vector<Unchecked> _unchecked;
    // Destroyed first, since it can call undecided()
    const std::unique_ptr<CalloutDevice> _pDevice;
};

}}
