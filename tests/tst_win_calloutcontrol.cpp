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

#include <common/src/common.h>
#include <QtTest>

#include <kapps_net/src/win/win_calloutcontrol.h>
#include <kapps_net/src/win/appidkey.h>
#include <algorithm>

using namespace kapps::net;

namespace
{
    // State shared with the fakes that CalloutControl owns
    struct Driver
    {
        bool present{true}, acceptRules{true}, isOpen{false};
        UINT32 version{PIA_CONTROL_VERSION};
        UINT32 flags{PIA_CONTROL_FLAG_TRACKING | PIA_CONTROL_FLAG_PROTECT};
        UINT64 generation{0};
        int ruleSets{0};
        std::vector<std::pair<std::wstring, UINT32>> rules;
        std::vector<PIA_PROCESS_DECISION> decisions;
        CalloutDevice::UndecidedFunc undecided;

        bool failDecisions{false};

        std::map<DWORD, std::wstring> images;
        std::set<DWORD> inaccessible;
        std::map<std::wstring, std::set<std::wstring>> signers;
        std::set<std::wstring> unreadable;
        std::map<std::wstring, int> signerReads;
    };

    class FakeDevice : public CalloutDevice
    {
    public:
        FakeDevice(Driver &driver) : _driver{driver} {}
        bool open(PIA_CONTROL_STATUS &status) override
        {
            if(!_driver.present)
                return false;
            _driver.isOpen = true;
            status = {};
            status.version = _driver.version;
            status.flags = _driver.flags;
            return true;
        }
        void close() override {_driver.isOpen = false;}
        bool setRules(const std::vector<unsigned char> &data, UINT64 &generation) override
        {
            if(!_driver.isOpen || !_driver.acceptRules)
                return false;
            // Read the data like the driver does
            auto pHeader = reinterpret_cast<const PIA_RULES_HEADER *>(data.data());
            auto pRules = reinterpret_cast<const PIA_RULE *>(pHeader + 1);
            if(data.size() < sizeof(*pHeader) + pHeader->ruleCount * sizeof(PIA_RULE) ||
                pHeader->version != PIA_CONTROL_VERSION)
            {
                return false;
            }
            _driver.rules.clear();
            for(UINT32 i=0; i<pHeader->ruleCount; ++i)
            {
                if(pRules[i].pathOffset + pRules[i].pathLength > data.size() ||
                    pRules[i].pathOffset % sizeof(wchar_t))
                {
                    return false;
                }
                _driver.rules.push_back({std::wstring{
                    reinterpret_cast<const wchar_t *>(data.data() + pRules[i].pathOffset),
                    pRules[i].pathLength / sizeof(wchar_t)}, pRules[i].type});
            }
            ++_driver.ruleSets;
            generation = ++_driver.generation;
            return true;
        }
        bool setProcess(const PIA_PROCESS_DECISION &decision) override
        {
            if(!_driver.isOpen || _driver.failDecisions)
                return false;
            _driver.decisions.push_back(decision);
            return true;
        }
        void setUndecidedFunc(UndecidedFunc func) override {_driver.undecided = std::move(func);}

    private:
        Driver &_driver;
    };

    class FakeProcessInfo : public CalloutProcessInfo
    {
    public:
        FakeProcessInfo(Driver &driver) : _driver{driver} {}
        bool getImagePath(DWORD pid, UINT64, std::wstring &path) override
        {
            if(_driver.inaccessible.count(pid))
                return false;
            auto itImage = _driver.images.find(pid);
            if(itImage == _driver.images.end())
                path.clear();   // It has exited
            else
                path = itImage->second;
            return true;
        }
        bool getSigners(const std::wstring &path, std::set<std::wstring> &signers) override
        {
            ++_driver.signerReads[path];
            if(_driver.unreadable.count(path))
                return false;
            signers = _driver.signers[path];
            return true;
        }

    private:
        Driver &_driver;
    };

    // Any executables that exist will do
    const std::wstring app{LR"(C:\Windows\System32\notepad.exe)"};
    const std::wstring otherApp{LR"(C:\Windows\System32\cmd.exe)"};
    const std::wstring helper{LR"(C:\App\helper.exe)"};

    std::wstring driverPath(const std::wstring &exe)
    {
        AppIdKey key{exe};
        auto path = key.printableString();
        return {path.data(), path.size()};
    }

    struct Test
    {
        Driver driver;
        CalloutControl control{std::unique_ptr<CalloutDevice>{new FakeDevice{driver}},
                               std::unique_ptr<CalloutProcessInfo>{new FakeProcessInfo{driver}}};

        UINT32 ruleIndex(const std::wstring &exe)
        {
            auto path = driverPath(exe);
            auto itRule = std::find_if(driver.rules.begin(), driver.rules.end(),
                [&](const auto &rule){return rule.first == path;});
            return static_cast<UINT32>(itRule - driver.rules.begin());
        }
        // Like the device - returns whether the control wants to check again later
        bool report(const std::vector<PIA_UNDECIDED_PROCESS> &processes)
        {
            return driver.undecided && driver.undecided(processes.data(), processes.size());
        }
        PIA_UNDECIDED_PROCESS helperProcess(DWORD pid, UINT64 generation)
        {
            PIA_UNDECIDED_PROCESS process{};
            process.generation = generation;
            process.createTime = 1234;
            process.processId = pid;
            process.ruleIndex = ruleIndex(app);
            return process;
        }
        bool startHelper(DWORD pid, UINT64 generation)
        {
            return report({helperProcess(pid, generation)});
        }
        // The time to check again has come
        bool checkAgain() {return report({});}
    };
}

class tst_win_calloutcontrol : public QObject
{
    Q_OBJECT

private slots:
    void sendsRules()
    {
        Test test;
        QVERIFY(test.control.connect());
        test.control.setRules({otherApp}, {app});

        QCOMPARE(test.driver.rules.size(), std::size_t{2});
        QCOMPARE(test.driver.rules[test.ruleIndex(app)].second, UINT32{PIA_RULE_VPN_ONLY});
        QCOMPARE(test.driver.rules[test.ruleIndex(otherApp)].second, UINT32{PIA_RULE_OTHER});
        QVERIFY(test.control.active());
    }

    // Like WinSplitTunnelTracker, "VPN only" wins
    void appWithBothRulesIsVpnOnly()
    {
        Test test;
        test.control.connect();
        test.control.setRules({app}, {app});

        QCOMPARE(test.driver.rules.size(), std::size_t{1});
        QCOMPARE(test.driver.rules[0].second, UINT32{PIA_RULE_VPN_ONLY});
    }

    void missingExecutableIsSkipped()
    {
        Test test;
        test.control.connect();
        test.control.setRules({}, {LR"(C:\does not exist\app.exe)", app});

        QCOMPARE(test.driver.rules.size(), std::size_t{1});
        QCOMPARE(test.ruleIndex(app), UINT32{0});
    }

    void rulesSetBeforeDriverStartsAreSent()
    {
        Test test;
        test.driver.present = false;
        QVERIFY(!test.control.connect());
        test.control.setRules({}, {app});
        QVERIFY(!test.control.active());

        test.driver.present = true;
        QVERIFY(test.control.connect());
        QCOMPARE(test.driver.rules.size(), std::size_t{1});
        QVERIFY(test.control.active());
    }

    // The driver keeps the rules until they're replaced
    void removedRulesAreCleared()
    {
        Test test;
        test.control.connect();
        test.control.setRules({}, {app});
        QCOMPARE(test.driver.rules.size(), std::size_t{1});
        test.control.setRules({}, {});
        QVERIFY(test.driver.rules.empty());
    }

    // Sending the same rules would make the driver report processes again
    void unchangedRulesAreNotSentAgain()
    {
        Test test;
        test.control.connect();
        test.control.setRules({}, {app});
        const int ruleSets{test.driver.ruleSets};
        QVERIFY(ruleSets > 0);
        test.control.setRules({}, {app});
        QCOMPARE(test.driver.ruleSets, ruleSets);
    }

    void oldDriverIsNotSupported_data()
    {
        QTest::addColumn<bool>("present");
        QTest::addColumn<unsigned>("version");
        QTest::addColumn<unsigned>("flags");
        QTest::newRow("no control device") << false << 1u << 3u;
        QTest::newRow("other version") << true << 2u << 3u;
        QTest::newRow("process tracking failed") << true << 1u << unsigned{PIA_CONTROL_FLAG_PROTECT};
        QTest::newRow("callouts failed") << true << 1u << unsigned{PIA_CONTROL_FLAG_TRACKING};
    }
    void oldDriverIsNotSupported()
    {
        QFETCH(bool, present);
        QFETCH(unsigned, version);
        QFETCH(unsigned, flags);
        Test test;
        test.driver.present = present;
        test.driver.version = version;
        test.driver.flags = flags;
        QVERIFY(!test.control.connect());
        test.control.setRules({}, {app});
        QVERIFY(!test.control.supported());
        QVERIFY(!test.control.active());
        // Don't prevent it from being replaced
        QVERIFY(!test.driver.isOpen);
    }

    // The driver is still enforcing the last rules it accepted
    void rejectedRulesAreNotActive()
    {
        Test test;
        test.control.connect();
        test.control.setRules({}, {app});
        test.driver.acceptRules = false;
        test.control.setRules({}, {app, otherApp});
        QVERIFY(test.control.supported());
        QVERIFY(!test.control.active());

        // Setting them again is another attempt
        test.driver.acceptRules = true;
        test.control.setRules({}, {app, otherApp});
        QVERIFY(test.control.active());
    }

    void disconnectClosesDevice()
    {
        Test test;
        test.control.connect();
        test.control.setRules({}, {app});
        QVERIFY(test.control.active());
        test.control.disconnect();
        QVERIFY(!test.driver.isOpen);
        QVERIFY(!test.control.supported());
        QVERIFY(!test.control.active());
    }

    void helperWithSameSignerIsVpnOnly()
    {
        Test test;
        test.driver.signers = {{app, {L"Maker", L"Other"}}, {helper, {L"Maker"}}};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        test.startHelper(50, test.driver.generation);

        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
        const auto &decision = test.driver.decisions[0];
        QCOMPARE(decision.decision, UINT32{PIA_DECISION_VPN_ONLY});
        QCOMPARE(decision.processId, UINT32{50});
        QCOMPARE(decision.createTime, UINT64{1234});
        QCOMPARE(decision.generation, test.driver.generation);
        QCOMPARE(decision.ruleIndex, test.ruleIndex(app));
    }

    void unrelatedProcessIsReleased_data()
    {
        QTest::addColumn<bool>("appSigned");
        QTest::addColumn<bool>("helperSigned");
        QTest::newRow("other signer") << true << true;
        QTest::newRow("helper not signed") << true << false;
        QTest::newRow("app not signed") << false << true;
        QTest::newRow("neither signed") << false << false;
    }
    void unrelatedProcessIsReleased()
    {
        QFETCH(bool, appSigned);
        QFETCH(bool, helperSigned);
        Test test;
        if(appSigned)
            test.driver.signers[app] = {L"Maker"};
        if(helperSigned)
            test.driver.signers[helper] = {L"Someone else"};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        test.startHelper(50, test.driver.generation);

        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
        QCOMPARE(test.driver.decisions[0].decision, UINT32{PIA_DECISION_UNRESTRICTED});
    }

    // The app could have been updated since the last helper started
    void currentSignerOfAppIsUsed()
    {
        Test test;
        test.driver.signers = {{app, {}}, {helper, {L"Maker"}}};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        test.startHelper(50, test.driver.generation);
        test.driver.signers[app] = {L"Maker"};
        test.startHelper(50, test.driver.generation);

        QCOMPARE(test.driver.decisions.size(), std::size_t{2});
        QCOMPARE(test.driver.decisions[1].decision, UINT32{PIA_DECISION_VPN_ONLY});
    }

    // Without an answer, the process can only use the VPN
    void unknownProcessStaysRestricted()
    {
        Test test;
        test.driver.signers[app] = {L"Maker"};
        test.control.connect();
        test.control.setRules({}, {app});
        // It has exited, so there's no reason to check it again
        QVERIFY(!test.startHelper(50, test.driver.generation));
        QVERIFY(test.driver.decisions.empty());
    }

    // Not the same as a file that has no signature
    void unreadableFileStaysRestricted_data()
    {
        QTest::addColumn<bool>("appUnreadable");
        QTest::newRow("app") << true;
        QTest::newRow("helper") << false;
    }
    void unreadableFileStaysRestricted()
    {
        QFETCH(bool, appUnreadable);
        Test test;
        test.driver.signers = {{app, {L"Maker"}}, {helper, {L"Maker"}}};
        test.driver.unreadable = {appUnreadable ? app : helper};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        test.startHelper(50, test.driver.generation);
        QVERIFY(test.driver.decisions.empty());
    }

    // The driver reports a process once, so it's up to us to try again.  For
    // example, a virus scanner can have a new file open.
    void unreadableFileIsCheckedAgain_data() {unreadableFileStaysRestricted_data();}
    void unreadableFileIsCheckedAgain()
    {
        QFETCH(bool, appUnreadable);
        Test test;
        test.driver.signers = {{app, {L"Maker"}}, {helper, {L"Someone else"}}};
        test.driver.unreadable = {appUnreadable ? app : helper};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        QVERIFY(test.startHelper(50, test.driver.generation));
        test.driver.unreadable.clear();
        QVERIFY(!test.checkAgain());

        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
        QCOMPARE(test.driver.decisions[0].processId, UINT32{50});
        QCOMPARE(test.driver.decisions[0].decision, UINT32{PIA_DECISION_UNRESTRICTED});
        // Done with it
        QVERIFY(!test.checkAgain());
        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
    }

    // Such as when memory is low
    void inaccessibleProcessIsCheckedAgain()
    {
        Test test;
        test.driver.signers = {{app, {L"Maker"}}, {helper, {L"Someone else"}}};
        test.driver.images[50] = helper;
        test.driver.inaccessible = {50};
        test.control.connect();
        test.control.setRules({}, {app});
        QVERIFY(test.startHelper(50, test.driver.generation));
        QVERIFY(test.driver.decisions.empty());
        test.driver.inaccessible.clear();
        QVERIFY(!test.checkAgain());
        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
        QCOMPARE(test.driver.decisions[0].decision, UINT32{PIA_DECISION_UNRESTRICTED});
    }

    void failedDecisionIsSentAgain()
    {
        Test test;
        test.driver.signers = {{app, {L"Maker"}}, {helper, {L"Someone else"}}};
        test.driver.images[50] = helper;
        test.driver.failDecisions = true;
        test.control.connect();
        test.control.setRules({}, {app});
        QVERIFY(test.startHelper(50, test.driver.generation));
        test.driver.failDecisions = false;
        QVERIFY(!test.checkAgain());
        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
        QCOMPARE(test.driver.decisions[0].processId, UINT32{50});
    }

    // The file might never become readable
    void checksBecomeLessFrequent()
    {
        Test test;
        test.driver.unreadable = {app};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        test.startHelper(50, test.driver.generation);
        // About an hour
        for(int i=0; i<3600; ++i)
            QVERIFY(test.checkAgain());
        QVERIFY(test.driver.signerReads[app] >= 60);
        QVERIFY(test.driver.signerReads[app] <= 70);
    }

    void exitedProcessIsNotCheckedAgain()
    {
        Test test;
        test.driver.unreadable = {helper};
        test.driver.signers[app] = {L"Maker"};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        QVERIFY(test.startHelper(50, test.driver.generation));
        test.driver.images.clear();
        QVERIFY(!test.checkAgain());
        QVERIFY(test.driver.decisions.empty());
    }

    // The driver reports it again with the current rules
    void outdatedProcessIsNotCheckedAgain_data()
    {
        QTest::addColumn<bool>("reconnect");
        QTest::newRow("rules changed") << false;
        QTest::newRow("driver restarted") << true;
    }
    void outdatedProcessIsNotCheckedAgain()
    {
        QFETCH(bool, reconnect);
        Test test;
        test.driver.unreadable = {helper};
        test.driver.signers[app] = {L"Maker"};
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        QVERIFY(test.startHelper(50, test.driver.generation));
        if(reconnect)
        {
            test.control.disconnect();
            test.driver.generation = 0; // The same generation is used again
            test.control.connect();
        }
        else
            test.control.setRules({}, {app, otherApp});
        test.driver.unreadable.clear();
        QVERIFY(!test.checkAgain());
        QVERIFY(test.driver.decisions.empty());
    }

    // An app can start many helpers at once, and reading signatures is slow
    void signersAreReadOnceForManyProcesses()
    {
        Test test;
        test.driver.signers = {{app, {L"Maker"}}, {helper, {L"Maker"}}};
        test.control.connect();
        test.control.setRules({}, {app});
        std::vector<PIA_UNDECIDED_PROCESS> processes;
        for(DWORD pid=50; pid<60; ++pid)
        {
            test.driver.images[pid] = helper;
            processes.push_back(test.helperProcess(pid, test.driver.generation));
        }
        test.report(processes);
        QCOMPARE(test.driver.decisions.size(), std::size_t{10});
        QCOMPARE(test.driver.signerReads[app], 1);
        QCOMPARE(test.driver.signerReads[helper], 1);
    }

    void unreadableFileIsReadOnceForManyProcesses_data() {unreadableFileStaysRestricted_data();}
    void unreadableFileIsReadOnceForManyProcesses()
    {
        QFETCH(bool, appUnreadable);
        const auto &file = appUnreadable ? app : helper;
        Test test;
        test.driver.signers = {{app, {L"Maker"}}, {helper, {L"Maker"}}};
        test.driver.unreadable = {file};
        test.control.connect();
        test.control.setRules({}, {app});
        std::vector<PIA_UNDECIDED_PROCESS> processes;
        for(DWORD pid=50; pid<60; ++pid)
        {
            test.driver.images[pid] = helper;
            processes.push_back(test.helperProcess(pid, test.driver.generation));
        }
        QVERIFY(test.report(processes));
        QCOMPARE(test.driver.signerReads[file], 1);
        QVERIFY(test.checkAgain());
        QCOMPARE(test.driver.signerReads[file], 2);
        test.driver.unreadable.clear();
        while(test.checkAgain());
        QCOMPARE(test.driver.decisions.size(), std::size_t{10});
    }

    // The driver reports it again with the current rules
    void outdatedReportIsIgnored()
    {
        Test test;
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({}, {app});
        const auto oldGeneration = test.driver.generation;
        test.control.setRules({}, {app, otherApp});
        test.startHelper(50, oldGeneration);
        QVERIFY(test.driver.decisions.empty());
        test.startHelper(50, test.driver.generation);
        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
    }

    void invalidRuleIndexIsIgnored()
    {
        Test test;
        test.driver.images[50] = helper;
        test.control.connect();
        test.control.setRules({otherApp}, {app});
        PIA_UNDECIDED_PROCESS process{};
        process.generation = test.driver.generation;
        process.processId = 50;
        process.ruleIndex = test.ruleIndex(otherApp);
        test.report({process});
        process.ruleIndex = 1000;
        test.report({process});
        QVERIFY(test.driver.decisions.empty());
    }

    void runningProcessIsAdded()
    {
        Test test;
        test.control.connect();
        test.control.setRules({otherApp}, {app});
        test.control.addVpnOnlyProcess({70, 5678, app});

        QCOMPARE(test.driver.decisions.size(), std::size_t{1});
        const auto &decision = test.driver.decisions[0];
        QCOMPARE(decision.decision, UINT32{PIA_DECISION_VPN_ONLY});
        QCOMPARE(decision.processId, UINT32{70});
        QCOMPARE(decision.createTime, UINT64{5678});
        QCOMPARE(decision.generation, test.driver.generation);
        QCOMPARE(decision.ruleIndex, test.ruleIndex(app));
    }

    void processOfUnknownAppIsNotAdded()
    {
        Test test;
        test.control.connect();
        test.control.setRules({otherApp}, {app});
        test.control.addVpnOnlyProcess({70, 5678, otherApp});
        test.control.addVpnOnlyProcess({71, 5678, helper});
        QVERIFY(test.driver.decisions.empty());
    }
};

QTEST_GUILESS_MAIN(tst_win_calloutcontrol)
#include TEST_MOC
