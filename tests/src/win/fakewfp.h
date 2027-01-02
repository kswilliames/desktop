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

#ifndef FAKEWFP_H
#define FAKEWFP_H

// A stand-in for the Windows Filtering Platform, so tests can apply firewall
// rules without changing this system's firewall, and can make requests fail.

#include "testprocess.h"
#include <fwpmu.h>
#include <list>
#include <map>

namespace wintest
{

struct GuidLess
{
    bool operator()(const GUID &a, const GUID &b) const {return std::memcmp(&a, &b, sizeof(a)) < 0;}
};

class FakeWfp
{
public:
    struct Filter
    {
        GUID key, layer, sublayer;
        FWPM_ACTION action;
        UINT8 weight;
        std::vector<BYTE> appId;    // Empty if it isn't for a specific app
    };
    struct State
    {
        std::map<GUID, Filter, GuidLess> filters;
        std::map<GUID, GUID, GuidLess> callouts;    // Key -> layer
        std::map<GUID, int, GuidLess> contexts, sublayers, providers;
    };

    FakeWfp()
    {
        _pPrevious = instance();
        instance() = this;
#define HOOK_WFP(name) _hooks.emplace_back(#name, reinterpret_cast<void*>(&name##Hook))
        // Used by AppIdKey too, so it has to handle real memory
        _pRealFree = reinterpret_cast<decltype(_pRealFree)>(
            ::GetProcAddress(::GetModuleHandleW(L"fwpuclnt.dll"), "FwpmFreeMemory0"));
        HOOK_WFP(FwpmFreeMemory0);
        HOOK_WFP(FwpmEngineOpen0);
        HOOK_WFP(FwpmEngineClose0);
        HOOK_WFP(FwpmTransactionBegin0);
        HOOK_WFP(FwpmTransactionCommit0);
        HOOK_WFP(FwpmTransactionAbort0);
        HOOK_WFP(FwpmProviderGetByKey0);
        HOOK_WFP(FwpmProviderAdd0);
        HOOK_WFP(FwpmProviderDeleteByKey0);
        HOOK_WFP(FwpmSubLayerGetByKey0);
        HOOK_WFP(FwpmSubLayerAdd0);
        HOOK_WFP(FwpmSubLayerDeleteByKey0);
        HOOK_WFP(FwpmFilterAdd0);
        HOOK_WFP(FwpmFilterDeleteByKey0);
        HOOK_WFP(FwpmFilterCreateEnumHandle0);
        HOOK_WFP(FwpmFilterEnum0);
        HOOK_WFP(FwpmFilterDestroyEnumHandle0);
        HOOK_WFP(FwpmCalloutAdd0);
        HOOK_WFP(FwpmCalloutDeleteByKey0);
        HOOK_WFP(FwpmCalloutCreateEnumHandle0);
        HOOK_WFP(FwpmCalloutEnum0);
        HOOK_WFP(FwpmCalloutDestroyEnumHandle0);
        HOOK_WFP(FwpmProviderContextAdd1);
        HOOK_WFP(FwpmProviderContextDeleteByKey0);
        HOOK_WFP(FwpmProviderContextCreateEnumHandle0);
        HOOK_WFP(FwpmProviderContextEnum1);
        HOOK_WFP(FwpmProviderContextDestroyEnumHandle0);
#undef HOOK_WFP
    }
    ~FakeWfp() {instance() = _pPrevious;}

    State state;    // What's in effect, doesn't include an unfinished transaction
    // Fail this many of the next requests
    int failBegins{0}, failCommits{0}, failFilterDeletes{0};
    GUID failSublayer{};    // This sublayer can't be added
    int commits{0};         // Successful ones

private:
    struct Enum {GUID layer; std::size_t next;};
    struct Memory {std::vector<std::vector<BYTE>> objects; std::vector<void*> pointers;};

    static FakeWfp *&instance() {static FakeWfp *pInstance{}; return pInstance;}
    static FakeWfp &wfp() {return *instance();}
    static State &current() {return wfp()._inTransaction ? wfp()._pending : wfp().state;}

    template<class ObjectT>
    static void enumResult(const std::vector<ObjectT> &objects, ObjectT ***pppEntries, UINT32 *pCount)
    {
        Memory memory;
        for(const auto &object : objects)
        {
            auto pBytes = reinterpret_cast<const BYTE*>(&object);
            memory.objects.emplace_back(pBytes, pBytes + sizeof(object));
        }
        for(auto &object : memory.objects)
            memory.pointers.push_back(object.data());
        memory.pointers.push_back(nullptr);
        *pppEntries = reinterpret_cast<ObjectT**>(memory.pointers.data());
        *pCount = static_cast<UINT32>(objects.size());
        wfp()._memory.emplace(memory.pointers.data(), std::move(memory));
    }
    template<class MapT, class ObjectT, class FillFuncT>
    static DWORD enumObjects(const MapT &objects, HANDLE handle, UINT32 max,
                             ObjectT ***pppEntries, UINT32 *pCount, FillFuncT fill)
    {
        auto pEnum = static_cast<Enum*>(handle);
        std::vector<ObjectT> all, page;
        for(const auto &object : objects)
        {
            ObjectT entry{};
            if(fill(object, pEnum->layer, entry))
                all.push_back(entry);
        }
        // Objects that were returned can be deleted before the next call, so
        // remember how many are left rather than a position
        if(pEnum->next == 0)
            pEnum->next = all.size() + 1;
        const std::size_t left{pEnum->next - 1};
        const std::size_t count{std::min<std::size_t>(left, max)};
        for(std::size_t i=all.size() - std::min(left, all.size()); i<all.size() && page.size()<count; ++i)
            page.push_back(all[i]);
        pEnum->next -= page.size();
        enumResult(page, pppEntries, pCount);
        return ERROR_SUCCESS;
    }
    static DWORD createEnum(const GUID &layer, HANDLE *pHandle)
    {
        *pHandle = new Enum{layer, 0};
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI destroyEnum(HANDLE handle)
    {
        delete static_cast<Enum*>(handle);
        return ERROR_SUCCESS;
    }
    template<class MapT>
    static DWORD erase(MapT &objects, const GUID *pKey, DWORD notFound)
    {
        return objects.erase(*pKey) ? ERROR_SUCCESS : notFound;
    }

    static void WINAPI FwpmFreeMemory0Hook(void **pp)
    {
        auto itMemory = wfp()._memory.find(*pp);
        if(itMemory == wfp()._memory.end())
            return wfp()._pRealFree(pp);
        wfp()._memory.erase(itMemory);
        *pp = nullptr;
    }
    static DWORD WINAPI FwpmEngineOpen0Hook(const wchar_t*, UINT32, SEC_WINNT_AUTH_IDENTITY_W*,
                                            const FWPM_SESSION0*, HANDLE *pEngine)
    {
        *pEngine = reinterpret_cast<HANDLE>(1);
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmEngineClose0Hook(HANDLE) {return ERROR_SUCCESS;}
    static DWORD WINAPI FwpmTransactionBegin0Hook(HANDLE, UINT32)
    {
        if(wfp()._inTransaction)
            return FWP_E_TXN_IN_PROGRESS;
        if(wfp().failBegins > 0)
        {
            --wfp().failBegins;
            return FWP_E_TIMEOUT;
        }
        wfp()._pending = wfp().state;
        wfp()._inTransaction = true;
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmTransactionCommit0Hook(HANDLE)
    {
        if(!wfp()._inTransaction)
            return FWP_E_NO_TXN_IN_PROGRESS;
        if(wfp().failCommits > 0)
        {
            --wfp().failCommits;
            return FWP_E_TIMEOUT;
        }
        wfp().state = std::move(wfp()._pending);
        wfp()._inTransaction = false;
        ++wfp().commits;
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmTransactionAbort0Hook(HANDLE)
    {
        if(!wfp()._inTransaction)
            return FWP_E_NO_TXN_IN_PROGRESS;
        wfp()._inTransaction = false;
        return ERROR_SUCCESS;
    }

    static DWORD WINAPI FwpmProviderGetByKey0Hook(HANDLE, const GUID *pKey, FWPM_PROVIDER0 **ppProvider)
    {
        *ppProvider = nullptr;
        return current().providers.count(*pKey) ? ERROR_SUCCESS : FWP_E_PROVIDER_NOT_FOUND;
    }
    static DWORD WINAPI FwpmProviderAdd0Hook(HANDLE, const FWPM_PROVIDER0 *pProvider, PSECURITY_DESCRIPTOR)
    {
        current().providers[pProvider->providerKey];
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmProviderDeleteByKey0Hook(HANDLE, const GUID *pKey)
    {
        return erase(current().providers, pKey, FWP_E_PROVIDER_NOT_FOUND);
    }
    static DWORD WINAPI FwpmSubLayerGetByKey0Hook(HANDLE, const GUID *pKey, FWPM_SUBLAYER0 **ppSublayer)
    {
        *ppSublayer = nullptr;
        return current().sublayers.count(*pKey) ? ERROR_SUCCESS : FWP_E_SUBLAYER_NOT_FOUND;
    }
    static DWORD WINAPI FwpmSubLayerAdd0Hook(HANDLE, const FWPM_SUBLAYER0 *pSublayer, PSECURITY_DESCRIPTOR)
    {
        if(pSublayer->subLayerKey == wfp().failSublayer)
            return ERROR_ACCESS_DENIED;
        current().sublayers[pSublayer->subLayerKey];
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmSubLayerDeleteByKey0Hook(HANDLE, const GUID *pKey)
    {
        return erase(current().sublayers, pKey, FWP_E_SUBLAYER_NOT_FOUND);
    }

    static DWORD WINAPI FwpmFilterAdd0Hook(HANDLE, const FWPM_FILTER0 *pFilter, PSECURITY_DESCRIPTOR, UINT64*)
    {
        if(!current().sublayers.count(pFilter->subLayerKey))
            return FWP_E_SUBLAYER_NOT_FOUND;
        if((pFilter->action.type & FWP_ACTION_FLAG_CALLOUT) &&
           !current().callouts.count(pFilter->action.calloutKey))
            return FWP_E_CALLOUT_NOT_FOUND;
        Filter filter{pFilter->filterKey, pFilter->layerKey, pFilter->subLayerKey,
                      pFilter->action, pFilter->weight.uint8, {}};
        for(UINT32 i=0; i<pFilter->numFilterConditions; ++i)
        {
            const auto &condition = pFilter->filterCondition[i];
            if(condition.fieldKey == FWPM_CONDITION_ALE_APP_ID)
            {
                const auto &blob = *condition.conditionValue.byteBlob;
                filter.appId.assign(blob.data, blob.data + blob.size);
            }
        }
        if(!current().filters.emplace(filter.key, filter).second)
            return FWP_E_ALREADY_EXISTS;
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmFilterDeleteByKey0Hook(HANDLE, const GUID *pKey)
    {
        if(wfp().failFilterDeletes > 0)
        {
            --wfp().failFilterDeletes;
            return FWP_E_TIMEOUT;
        }
        return erase(current().filters, pKey, FWP_E_FILTER_NOT_FOUND);
    }
    static DWORD WINAPI FwpmFilterCreateEnumHandle0Hook(HANDLE, const FWPM_FILTER_ENUM_TEMPLATE0 *pTemplate, HANDLE *pHandle)
    {
        return createEnum(pTemplate->layerKey, pHandle);
    }
    static DWORD WINAPI FwpmFilterEnum0Hook(HANDLE, HANDLE handle, UINT32 max, FWPM_FILTER0 ***pppEntries, UINT32 *pCount)
    {
        return enumObjects(current().filters, handle, max, pppEntries, pCount,
            [](const auto &object, const GUID &layer, FWPM_FILTER0 &entry)
            {
                entry.filterKey = object.first;
                return object.second.layer == layer;
            });
    }
    static DWORD WINAPI FwpmFilterDestroyEnumHandle0Hook(HANDLE, HANDLE handle) {return destroyEnum(handle);}

    static DWORD WINAPI FwpmCalloutAdd0Hook(HANDLE, const FWPM_CALLOUT0 *pCallout, PSECURITY_DESCRIPTOR, UINT32*)
    {
        return current().callouts.emplace(pCallout->calloutKey, pCallout->applicableLayer).second ?
            ERROR_SUCCESS : FWP_E_ALREADY_EXISTS;
    }
    static DWORD WINAPI FwpmCalloutDeleteByKey0Hook(HANDLE, const GUID *pKey)
    {
        for(const auto &filter : current().filters)
        {
            if((filter.second.action.type & FWP_ACTION_FLAG_CALLOUT) && filter.second.action.calloutKey == *pKey)
                return FWP_E_IN_USE;
        }
        return erase(current().callouts, pKey, FWP_E_CALLOUT_NOT_FOUND);
    }
    static DWORD WINAPI FwpmCalloutCreateEnumHandle0Hook(HANDLE, const FWPM_CALLOUT_ENUM_TEMPLATE0 *pTemplate, HANDLE *pHandle)
    {
        return createEnum(pTemplate->layerKey, pHandle);
    }
    static DWORD WINAPI FwpmCalloutEnum0Hook(HANDLE, HANDLE handle, UINT32 max, FWPM_CALLOUT0 ***pppEntries, UINT32 *pCount)
    {
        return enumObjects(current().callouts, handle, max, pppEntries, pCount,
            [](const auto &object, const GUID &layer, FWPM_CALLOUT0 &entry)
            {
                entry.calloutKey = object.first;
                return object.second == layer;
            });
    }
    static DWORD WINAPI FwpmCalloutDestroyEnumHandle0Hook(HANDLE, HANDLE handle) {return destroyEnum(handle);}

    static DWORD WINAPI FwpmProviderContextAdd1Hook(HANDLE, const FWPM_PROVIDER_CONTEXT1 *pContext, PSECURITY_DESCRIPTOR, UINT64*)
    {
        current().contexts[pContext->providerContextKey];
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI FwpmProviderContextDeleteByKey0Hook(HANDLE, const GUID *pKey)
    {
        return erase(current().contexts, pKey, FWP_E_PROVIDER_CONTEXT_NOT_FOUND);
    }
    static DWORD WINAPI FwpmProviderContextCreateEnumHandle0Hook(HANDLE, const FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0*, HANDLE *pHandle)
    {
        return createEnum({}, pHandle);
    }
    static DWORD WINAPI FwpmProviderContextEnum1Hook(HANDLE, HANDLE handle, UINT32 max, FWPM_PROVIDER_CONTEXT1 ***pppEntries, UINT32 *pCount)
    {
        return enumObjects(current().contexts, handle, max, pppEntries, pCount,
            [](const auto &object, const GUID &, FWPM_PROVIDER_CONTEXT1 &entry)
            {
                entry.providerContextKey = object.first;
                return true;
            });
    }
    static DWORD WINAPI FwpmProviderContextDestroyEnumHandle0Hook(HANDLE, HANDLE handle) {return destroyEnum(handle);}

private:
    FakeWfp *_pPrevious{};
    bool _inTransaction{false};
    State _pending;
    std::map<void*, Memory> _memory;
    void (WINAPI *_pRealFree)(void**){};
    std::list<ImportHook> _hooks;
};

}

#endif
