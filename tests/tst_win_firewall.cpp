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

#include <kapps_core/src/winapi.h>
#include <kapps_net/src/win/appidkey.h>
#include <kapps_net/src/win/wfp_firewall.h>
#include <kapps_net/src/win/win_firewall.h>
#include "src/win/fakewfp.h"

using namespace kapps::net;

namespace
{
    enum : UINT64 {TunnelLuid = 0x35000000000000, OtherLuid = 0x6000000000000};

    bool matches(const FWPM_FILTER_CONDITION &condition, const AppIdKey &appId,
                 UINT64 luid, const QHostAddress &address)
    {
        const auto &value = condition.conditionValue;
        if(condition.fieldKey == FWPM_CONDITION_ALE_APP_ID)
        {
            const FWP_BYTE_BLOB &expected{*appId.data()};
            return condition.matchType == FWP_MATCH_EQUAL &&
                value.type == FWP_BYTE_BLOB_TYPE &&
                value.byteBlob->size == expected.size &&
                std::equal(expected.data, expected.data + expected.size, value.byteBlob->data);
        }
        if(condition.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE)
        {
            return condition.matchType == FWP_MATCH_NOT_EQUAL &&
                value.type == FWP_UINT64 && *value.uint64 != luid;
        }
        if(condition.fieldKey != FWPM_CONDITION_IP_REMOTE_ADDRESS ||
           condition.matchType != FWP_MATCH_RANGE || value.type != FWP_RANGE_TYPE)
            return false;
        const FWP_VALUE &low{value.rangeValue->valueLow}, &high{value.rangeValue->valueHigh};
        if(address.protocol() == QAbstractSocket::IPv6Protocol)
        {
            const Q_IPV6ADDR bytes{address.toIPv6Address()};
            return low.type == FWP_BYTE_ARRAY16_TYPE && high.type == FWP_BYTE_ARRAY16_TYPE &&
                std::memcmp(low.byteArray16->byteArray16, bytes.c, 16) <= 0 &&
                std::memcmp(bytes.c, high.byteArray16->byteArray16, 16) <= 0;
        }
        return low.type == FWP_UINT32 && high.type == FWP_UINT32 &&
            low.uint32 <= address.toIPv4Address() && address.toIPv4Address() <= high.uint32;
    }

    // Evaluate conditions like WFP: conditions on the same field are OR'd, then
    // the fields are AND'd.
    bool applies(const FWPM_FILTER &filter, const AppIdKey &appId, UINT64 luid,
                 const char *pAddress)
    {
        const QHostAddress address{pAddress};
        for(UINT32 i=0; i<filter.numFilterConditions; ++i)
        {
            bool anyMatch{false};
            for(UINT32 j=0; j<filter.numFilterConditions; ++j)
            {
                if(filter.filterCondition[j].fieldKey == filter.filterCondition[i].fieldKey)
                    anyMatch = anyMatch || matches(filter.filterCondition[j], appId, luid, address);
            }
            if(!anyMatch)
                return false;
        }
        return true;
    }
}

class tst_win_firewall : public QObject
{
    Q_OBJECT

private:
    // These have to be programs that exist to get an app ID
    AppIdKey _app{L"C:\\Windows\\System32\\cmd.exe"};
    AppIdKey _otherApp{L"C:\\Windows\\System32\\notepad.exe"};
    const GUID _callout{1}, _context{2};

    // These filters apply to every process.  If the driver isn't loaded, they
    // must neither block the whole system nor permit anything that the other
    // rules block.
    void verifyRestrictedFilter(const FWPM_FILTER &filter)
    {
        QVERIFY(filter.subLayerKey == g_wfpProtectSublayer.subLayerKey);
        QVERIFY(filter.action.calloutKey == _callout);
        QCOMPARE(filter.action.type, FWP_ACTION_TYPE{FWP_ACTION_CALLOUT_UNKNOWN});
        QVERIFY(filter.flags & FWPM_FILTER_FLAG_PERSISTENT);
        QVERIFY(filter.flags & FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED);
        QVERIFY(!(filter.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT));
    }

    // Use these with FakeWfp only
    FirewallConfig fakeConfig()
    {
        static wchar_t name[]{L"test"};
        FirewallConfig config{};
        auto &brand = config.brandInfo;
        brand.pWfpFilterName = brand.pWfpFilterDescription = name;
        brand.pWfpProviderCtxName = brand.pWfpProviderCtxDescription = name;
        brand.pWfpCalloutName = brand.pWfpCalloutDescription = name;
        unsigned long id{2};
        for(GUID *pGuid : {&brand.wfpBrandProvider, &brand.wfpBrandSublayer,
                           &brand.wfpBrandProtectSublayer, &brand.wfpCalloutBindV4,
                           &brand.wfpCalloutConnectV4, &brand.wfpCalloutFlowEstablishedV4,
                           &brand.wfpCalloutConnectAuthV4, &brand.wfpCalloutIppacketInboundV4,
                           &brand.wfpCalloutIppacketOutboundV4, &brand.wfpCalloutRestrictedBindV4,
                           &brand.wfpCalloutRestrictedConnectV4, &brand.wfpCalloutProtectConnectV4,
                           &brand.wfpCalloutProtectConnectV6, &brand.wfpCalloutProtectAcceptV4,
                           &brand.wfpCalloutProtectAcceptV6})
            *pGuid = GUID{id++};
        brand.enableDnscache = [](bool){};
        return config;
    }
    // Connected, with an "Only VPN" app, and the VPN doesn't have the default
    // route
    FirewallParams vpnOnlyParams()
    {
        FirewallParams params{};
        params.tunnelDeviceName = std::to_string(TunnelLuid);
        params.tunnelDeviceLocalAddress = "10.0.0.2";
        params.allowVPN = params.blockDNS = params.allowLoopback = true;
        params.isConnected = params.hasConnected = params.enableSplitTunnel = true;
        params.bypassDefaultApps = params.splitTunnelDnsEnabled = true;
        params.effectiveDnsServers = {"10.0.0.1"};
        params.vpnOnlyApps.insert(std::make_shared<AppIdKey>(L"C:\\Windows\\System32\\cmd.exe"));
        params.protectVpnOnlyProcesses = true;
        return params;
    }
    // The rules without their keys, which are random
    std::multiset<std::string> rules(const wintest::FakeWfp &wfp)
    {
        std::multiset<std::string> result;
        auto add = [&](const QByteArray &type, const GUID &key, int weight = 0, UINT32 action = 0)
        {
            result.insert((type + QUuid{key}.toByteArray() + ' ' + QByteArray::number(weight) +
                           ' ' + QByteArray::number(action, 16)).toStdString());
        };
        for(const auto &filter : wfp.state.filters)
            add(filter.second.appId.empty() ? "filter" : "app filter", filter.second.layer,
                filter.second.weight, filter.second.action.type);
        for(const auto &callout : wfp.state.callouts)
            add("callout", callout.first);
        for(const auto &context : wfp.state.contexts)
            add("context", GUID{}, context.second);
        return result;
    }
    std::multiset<std::string> expectedRules(const FirewallParams &params)
    {
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        firewall.applyRules(params);
        return rules(wfp);
    }
    // A rule from a daemon that didn't shut down cleanly
    GUID addOldRule(wintest::FakeWfp &wfp)
    {
        const GUID key{100};
        wfp.state.filters[key] = {key, FWPM_LAYER_ALE_AUTH_CONNECT_V4, GUID{3}, {FWP_ACTION_BLOCK}, 15, {}};
        return key;
    }
    // Weight of the app's only filter with this layer and action, or -1
    int appWeight(const wintest::FakeWfp &wfp, const GUID &layer, UINT32 action, int minWeight = 0)
    {
        int weight{-1};
        const FWP_BYTE_BLOB &appId{*_app.data()};
        for(const auto &entry : wfp.state.filters)
        {
            const auto &filter = entry.second;
            if(filter.layer == layer && filter.action.type == action && filter.weight >= minWeight &&
               filter.appId == std::vector<BYTE>(appId.data, appId.data + appId.size))
            {
                if(weight >= 0)
                    return -2;
                weight = filter.weight;
            }
        }
        return weight;
    }

private slots:
    void initTestCase()
    {
        QVERIFY(!_app.empty());
        QVERIFY(!_otherApp.empty());
        // Normally set by FirewallEngine from the brand info
        g_wfpSublayer.subLayerKey = GUID{3};
        g_wfpProtectSublayer.subLayerKey = GUID{4};
    }

    void appIsBlockedOutsideTunnel()
    {
        AppOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND> filter{_app, TunnelLuid, 15};
        QVERIFY(applies(filter, _app, OtherLuid, "1.1.1.1"));
        QVERIFY(!applies(filter, _app, TunnelLuid, "1.1.1.1"));
        QVERIFY(!applies(filter, _otherApp, OtherLuid, "1.1.1.1"));
    }

    void appIsBlockedEverywhereWithoutTunnel()
    {
        AppOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND> filter{_app, 0, 15};
        QVERIFY(applies(filter, _app, OtherLuid, "1.1.1.1"));
        QVERIFY(applies(filter, _app, TunnelLuid, "1.1.1.1"));
        QVERIFY(!applies(filter, _otherApp, OtherLuid, "1.1.1.1"));
        QVERIFY(!applies(filter, _app, OtherLuid, "192.168.1.1"));
    }

    // Loopback, LAN, multicast and broadcast addresses are left to other rules
    void onlyInternetAddressesAreBlocked_data()
    {
        QTest::addColumn<bool>("blocked");
        for(const char *pAddress : {"0.0.0.0", "9.255.255.255", "11.0.0.0",
                "126.255.255.255", "128.0.0.0", "169.253.255.255",
                "169.255.0.0", "172.15.255.255", "172.32.0.0",
                "192.167.255.255", "192.169.0.0", "223.255.255.255",
                "240.0.0.0", "255.255.255.254"})
            QTest::newRow(pAddress) << true;
        for(const char *pAddress : {"10.0.0.0", "10.255.255.255", "127.0.0.0",
                "127.255.255.255", "169.254.0.0", "169.254.255.255",
                "172.16.0.0", "172.31.255.255", "192.168.0.0",
                "192.168.255.255", "224.0.0.0", "239.255.255.255",
                "255.255.255.255"})
            QTest::newRow(pAddress) << false;
    }
    void onlyInternetAddressesAreBlocked()
    {
        QFETCH(bool, blocked);
        AppOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND> out{_app, TunnelLuid, 15};
        AppOutsideTunnelFilter<FWP_DIRECTION_INBOUND> in{_app, TunnelLuid, 15};
        QCOMPARE(applies(out, _app, OtherLuid, QTest::currentDataTag()), blocked);
        QCOMPARE(applies(in, _app, OtherLuid, QTest::currentDataTag()), blocked);
        // The callout driver checks the same connections, for any app
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V4> anyOut{_callout, TunnelLuid};
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_INBOUND, FWP_IP_VERSION_V4> anyIn{_callout, TunnelLuid};
        QCOMPARE(applies(anyOut, _otherApp, OtherLuid, QTest::currentDataTag()), blocked);
        QCOMPARE(applies(anyIn, _otherApp, OtherLuid, QTest::currentDataTag()), blocked);
        QVERIFY(!applies(anyOut, _otherApp, TunnelLuid, QTest::currentDataTag()));
        QVERIFY(!applies(anyIn, _otherApp, TunnelLuid, QTest::currentDataTag()));
    }

    void restrictedIpv6IsChecked_data()
    {
        QTest::addColumn<bool>("checked");
        for(const char *pAddress : {"::2", "::ffff:1.1.1.1", "64:ff9b::101:101",
                "2000::", "2606:4700:4700::1111", "3fff::", "fbff:ffff::1",
                "fe00::", "fe7f:ffff::1", "fec0::", "feff:ffff::1"})
            QTest::newRow(pAddress) << true;
        for(const char *pAddress : {"::1", "fc00::", "fd12::1", "fdff:ffff::1",
                "fe80::", "fe80::1", "febf:ffff::1", "ff00::", "ff02::fb"})
            QTest::newRow(pAddress) << false;
    }
    void restrictedIpv6IsChecked()
    {
        QFETCH(bool, checked);
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V6> out{_callout, TunnelLuid};
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_INBOUND, FWP_IP_VERSION_V6> in{_callout, TunnelLuid};
        QCOMPARE(applies(out, _app, OtherLuid, QTest::currentDataTag()), checked);
        QCOMPARE(applies(in, _app, OtherLuid, QTest::currentDataTag()), checked);
    }

    void restrictedIsCheckedEverywhereWithoutTunnel()
    {
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V4> v4{_callout, 0};
        QVERIFY(applies(v4, _app, TunnelLuid, "1.1.1.1"));
        QVERIFY(!applies(v4, _app, TunnelLuid, "192.168.1.1"));
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V6> v6{_callout, 0};
        QVERIFY(applies(v6, _app, TunnelLuid, "2606:4700:4700::1111"));
    }

    void restrictedFiltersUseEachLayer()
    {
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V4> out4{_callout, TunnelLuid};
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V6> out6{_callout, TunnelLuid};
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_INBOUND, FWP_IP_VERSION_V4> in4{_callout, TunnelLuid};
        RestrictedOutsideTunnelFilter<FWP_DIRECTION_INBOUND, FWP_IP_VERSION_V6> in6{_callout, TunnelLuid};
        RestrictedRedirectFilter redirect{_callout, FWPM_LAYER_ALE_BIND_REDIRECT_V4, _context};
        QVERIFY(out4.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        QVERIFY(out6.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        QVERIFY(in4.layerKey == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        QVERIFY(in6.layerKey == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
        QVERIFY(redirect.layerKey == FWPM_LAYER_ALE_BIND_REDIRECT_V4);
        verifyRestrictedFilter(out4);
        verifyRestrictedFilter(out6);
        verifyRestrictedFilter(in4);
        verifyRestrictedFilter(in6);
        verifyRestrictedFilter(redirect);
    }

    void restrictedRedirectHasContext()
    {
        RestrictedRedirectFilter redirect{_callout, FWPM_LAYER_ALE_BIND_REDIRECT_V4, _context};
        QCOMPARE(redirect.numFilterConditions, UINT32{0});
        QVERIFY(redirect.flags & FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT);
        QVERIFY(redirect.providerContextKey == _context);
    }

    // The filters for restricted processes are evaluated before the others, so
    // that the callouts see all connections
    void protectSublayerIsFirst()
    {
        QVERIFY(g_wfpProtectSublayer.weight > g_wfpSublayer.weight);
        QVERIFY(g_wfpProtectSublayer.flags & FWPM_SUBLAYER_FLAG_PERSISTENT);
        QVERIFY(g_wfpProtectSublayer.providerKey == g_wfpSublayer.providerKey);
    }

    void bothDirectionsAreBlocked()
    {
        AppOutsideTunnelFilter<FWP_DIRECTION_OUTBOUND> out{_app, TunnelLuid, 15};
        QVERIFY(out.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        QCOMPARE(out.action.type, FWP_ACTION_TYPE{FWP_ACTION_BLOCK});
        QCOMPARE(out.weight.uint8, UINT8{15});
        AppOutsideTunnelFilter<FWP_DIRECTION_INBOUND> in{_app, TunnelLuid, 15};
        QVERIFY(in.layerKey == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        QCOMPARE(in.action.type, FWP_ACTION_TYPE{FWP_ACTION_BLOCK});
        QCOMPARE(in.weight.uint8, UINT8{15});
    }

    void incomingIpv6IsBlocked()
    {
        AppOutsideTunnelFilter<FWP_DIRECTION_INBOUND, FWP_IP_VERSION_V6> in{_app, TunnelLuid, 15};
        QVERIFY(in.layerKey == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
        QCOMPARE(in.action.type, FWP_ACTION_TYPE{FWP_ACTION_BLOCK});
        QVERIFY(applies(in, _app, OtherLuid, "2606:4700:4700::1111"));
        QVERIFY(!applies(in, _app, TunnelLuid, "2606:4700:4700::1111"));
        QVERIFY(!applies(in, _otherApp, OtherLuid, "2606:4700:4700::1111"));
        QVERIFY(!applies(in, _app, OtherLuid, "::1"));
        QVERIFY(!applies(in, _app, OtherLuid, "fe80::1"));
        QVERIFY(!applies(in, _app, OtherLuid, "fd12::1"));
    }

    // The rules have to be created again if the tunnel's interface changes
    void newTunnelInterfaceIsDetected()
    {
        SplitTunnelFirewallParams before{}, after{};
        before._tunnelLuid = after._tunnelLuid = TunnelLuid;
        QVERIFY(before == after);
        after._tunnelLuid = OtherLuid;
        QVERIFY(!(before == after));
    }

    // ... or if the driver starts or stops tracking processes
    void newProcessProtectionIsDetected()
    {
        SplitTunnelFirewallParams before{}, after{};
        after._protectVpnOnlyProcesses = true;
        QVERIFY(!(before == after));
    }

    // An "Only VPN" app is blocked outside the VPN even where DNS is permitted
    void vpnOnlyAppRulesAreCreated()
    {
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK), 15);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT), 14);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK), 14);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWP_ACTION_BLOCK), 15);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_ACTION_BLOCK), 15);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_BIND_REDIRECT_V4, FWP_ACTION_CALLOUT_TERMINATING), 15);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, FWP_ACTION_CALLOUT_TERMINATING), 15);
    }

    void vpnOnlyAppIsBlockedWhenDisconnected()
    {
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        auto params = vpnOnlyParams();
        params.isConnected = params.hasConnected = params.allowVPN = params.blockDNS = false;
        params.tunnelDeviceName.clear();
        params.tunnelDeviceLocalAddress.clear();
        firewall.applyRules(params);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK), 14);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT), -1);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK), 14);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWP_ACTION_BLOCK), 15);
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_ACTION_BLOCK), 15);
    }

    // 4 to block connections outside the VPN, 2 to send new sockets into it
    void restrictedProcessRulesAreCreated()
    {
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        auto params = vpnOnlyParams();
        auto count = [&]
        {
            return std::count_if(wfp.state.filters.begin(), wfp.state.filters.end(),
                [](const auto &entry){return entry.second.sublayer == g_wfpProtectSublayer.subLayerKey;});
        };
        firewall.applyRules(params);
        QCOMPARE(count(), 6);
        params.isConnected = params.hasConnected = false;
        firewall.applyRules(params);
        QCOMPARE(count(), 4);
        params.protectVpnOnlyProcesses = false;
        firewall.applyRules(params);
        QCOMPARE(count(), 0);
    }

    // There must not be a time without rules
    void oldRulesAreReplacedInOneStep()
    {
        wintest::FakeWfp wfp;
        const GUID old{addOldRule(wfp)};
        WinFirewall firewall{fakeConfig()};
        QCOMPARE(wfp.state.filters.count(old), std::size_t{1});
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(wfp.commits, 1);
        const auto actual = rules(wfp);
        QCOMPARE(actual, expectedRules(vpnOnlyParams()));
    }

    void failedCommitIsRetried()
    {
        const auto expected = expectedRules(vpnOnlyParams());
        wintest::FakeWfp wfp;
        addOldRule(wfp);
        WinFirewall firewall{fakeConfig()};
        wfp.failCommits = 1;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(rules(wfp), expected);
    }

    // If it keeps failing, the previous rules stay until the next time
    void failedCommitKeepsPreviousRules()
    {
        const auto expected = expectedRules(vpnOnlyParams());
        wintest::FakeWfp wfp;
        const GUID old{addOldRule(wfp)};
        WinFirewall firewall{fakeConfig()};
        wfp.failCommits = 100;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(wfp.state.filters.size(), std::size_t{1});
        QCOMPARE(wfp.state.filters.count(old), std::size_t{1});
        wfp.failCommits = 0;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(rules(wfp), expected);
    }

    // Without a transaction, the rules would be replaced one at a time
    void failedBeginIsRetried()
    {
        const auto expected = expectedRules(vpnOnlyParams());
        wintest::FakeWfp wfp;
        addOldRule(wfp);
        WinFirewall firewall{fakeConfig()};
        wfp.failBegins = 1;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(wfp.commits, 1);
        QCOMPARE(rules(wfp), expected);
        QVERIFY(!firewall.needsRetry());
    }

    void failedBeginKeepsPreviousRules()
    {
        const auto expected = expectedRules(vpnOnlyParams());
        wintest::FakeWfp wfp;
        const GUID old{addOldRule(wfp)};
        WinFirewall firewall{fakeConfig()};
        wfp.failBegins = 100;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(wfp.state.filters.size(), std::size_t{1});
        QCOMPARE(wfp.state.filters.count(old), std::size_t{1});
        QVERIFY(firewall.needsRetry());
        wfp.failBegins = 0;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(rules(wfp), expected);
        QVERIFY(!firewall.needsRetry());
    }

    void failedCommitNeedsRetry()
    {
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        wfp.failCommits = 100;
        firewall.applyRules(vpnOnlyParams());
        QVERIFY(firewall.needsRetry());
        wfp.failCommits = 0;
        firewall.applyRules(vpnOnlyParams());
        QVERIFY(!firewall.needsRetry());
    }

    // A rule that couldn't be removed must not stay in effect
    void failedRemovalOfChangedRuleIsRetried()
    {
        auto changed = vpnOnlyParams();
        changed.tunnelDeviceName = std::to_string(OtherLuid);
        const auto expected = expectedRules(changed);
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        firewall.applyRules(vpnOnlyParams());
        wfp.failFilterDeletes = 1;
        firewall.applyRules(changed);
        QCOMPARE(wfp.failFilterDeletes, 0);
        QVERIFY(firewall.needsRetry());
        firewall.applyRules(changed);
        QCOMPARE(rules(wfp), expected);
        QVERIFY(!firewall.needsRetry());
    }

    void failedCommitOfChangeIsRepaired()
    {
        auto changed = vpnOnlyParams();
        changed.tunnelDeviceName = std::to_string(OtherLuid);
        changed.allowLAN = true;
        changed.effectiveDnsServers = {"10.0.0.3"};
        const auto before = expectedRules(vpnOnlyParams()), after = expectedRules(changed);
        QVERIFY(before != after);
        wintest::FakeWfp wfp;
        WinFirewall firewall{fakeConfig()};
        firewall.applyRules(vpnOnlyParams());
        wfp.failCommits = 100;
        firewall.applyRules(changed);
        QCOMPARE(rules(wfp), before);
        wfp.failCommits = 0;
        firewall.applyRules(changed);
        QCOMPARE(rules(wfp), after);
    }

    void failedRemovalIsRetried()
    {
        const auto expected = expectedRules(vpnOnlyParams());
        wintest::FakeWfp wfp;
        const GUID old{addOldRule(wfp)};
        WinFirewall firewall{fakeConfig()};
        wfp.failFilterDeletes = 1;
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(wfp.state.filters.count(old), std::size_t{1});
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(rules(wfp), expected);
        // Then it doesn't replace them again
        const auto filters = wfp.state.filters;
        firewall.applyRules(vpnOnlyParams());
        QVERIFY(std::equal(filters.begin(), filters.end(), wfp.state.filters.begin(), wfp.state.filters.end(),
            [](const auto &a, const auto &b){return a.first == b.first;}));
    }

    // The kill switch and the app rules don't need this sublayer
    void firewallWorksWithoutProtectSublayer()
    {
        wintest::FakeWfp wfp;
        wfp.failSublayer = fakeConfig().brandInfo.wfpBrandProtectSublayer;
        WinFirewall firewall{fakeConfig()};
        firewall.applyRules(vpnOnlyParams());
        QCOMPARE(appWeight(wfp, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK), 15);
    }

    void nothingIsLeftAfterShutdown()
    {
        wintest::FakeWfp wfp;
        {
            WinFirewall firewall{fakeConfig()};
            firewall.applyRules(vpnOnlyParams());
        }
        QVERIFY(rules(wfp).empty());
        QVERIFY(wfp.state.sublayers.empty() && wfp.state.providers.empty());
    }
};

QTEST_GUILESS_MAIN(tst_win_firewall)
#include TEST_MOC
