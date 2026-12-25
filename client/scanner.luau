-- BloxSentinel Client v0.7.2 | Client-side read-only inventory + signature + behavioral probe detection.
-- Run on experiences you own or are authorized to audit.
-- Behavioral probe FIRES remotes and MUST only be used on your own/authorized games.
local Sentinel = {}
local Players = game:GetService("Players")
local HttpService = game:GetService("HttpService")
local player = Players.LocalPlayer
assert(player, "BloxSentinel Client must run in a Roblox client context")
local VERSION = "0.7.2"
local LIMIT = 250
local MAX_SOURCE = 256000
local running, busy, closed = false, false, false
local records, connections, knownObjects = {}, {}, {}
local stats = {objects=0, remotes=0, scripts=0, readable=0, skipped=0, empty=0, noTokens=0, truncated=0, sourceBytes=0, analyzedBytes=0, errors=0, signals=0, criticals=0, backdoors=0}
local lastReport = ""
local watchStarted=os.clock()
local baseline = nil
local gui,list,status,search,footer
local filterMode="Observations"
local filters={"Observations","Findings","Backdoors","Remotes","Scripts","Unassessed","All","Diff"}
local statsDirty=true
local inventoryRevision=0
local lastRenderedKey=nil
local probing=false
local probeResults={}
local probeDiagnostics=nil

-- === KURAL TABLOSU ===
local rules = {
    {id="DYNAMIC_CODE", pattern="loadstring%s*%(", severity="review", description="Dynamic code evaluation; inspect origin and authorization."},
    {id="ASSET_REQUIRE", pattern="require%s*%(%s*%d+", severity="review", description="External asset module dependency; verify ownership and contents."},
    {id="REQUIRE_LOAD_CHAIN", pattern="require%s*%(%s*%d+%s*%)%s*%.", severity="critical", description="CRITICAL: require(assetId).method chain. Classic backdoor loader pattern."},
    {id="KNOWN_BACKDOOR_ASSET_6666666", pattern="require%s*%(%s*6666666%s*%)", severity="critical", description="CRITICAL: Known backdoor asset ID 6666666 (c00lkidd family)."},
    {id="KNOWN_BACKDOOR_ASSET_LOAD", pattern="require%s*%(%s*%d+%s*%)%s*%.%s*load%s*%(", severity="critical", description="CRITICAL: require(NNN).load(...) pattern, common backdoor bootstrap."},
    {id="LOADSTRING_REQUIRE", pattern="loadstring%s*%(%s*require", severity="critical", description="CRITICAL: loadstring(require(...)) chain."},
    {id="HTTP_REQUEST", pattern=":%s*getasync%s*%(", severity="info", description="HTTP read; verify endpoint and usage."},
    {id="HTTP_REQUEST", pattern=":%s*requestasync%s*%(", severity="info", description="HTTP request; verify endpoint and usage."},
    {id="HTTP_POST", pattern=":%s*postasync%s*%(", severity="info", description="HTTP submission; verify destination and data."},
    {id="ENCODING", pattern="string%s*%.%s*char%s*%(", severity="info", description="Character construction; may be normal encoding or obfuscation."},
    {id="ENCODING_REVERSE", pattern="string%s*%.%s*reverse%s*%(", severity="info", description="String reverse; often used in obfuscation."},
    {id="ENVIRONMENT_ACCESS", pattern="getfenv%s*%(", severity="info", description="Dynamic environment access; review its purpose."},
    {id="ENVIRONMENT_CHANGE", pattern="setfenv%s*%(", severity="review", description="Dynamic environment modification; review its purpose."},
    {id="ASSET_INSERTION", pattern=":%s*loadasset%s*%(", severity="review", description="Dynamic asset loading; review asset origin."},
    {id="SHARED_STATE", pattern="_g%s*%[", severity="info", description="Global table access; review shared state dependencies."},
    {id="HTTP_JSON_DECODE", pattern=":%s*jsondecode%s*%(", severity="info", description="External or serialized data parsing."},
    {id="SERVER_HANDLER", pattern="%.onserverevent%s*:%s*connect%s*%(", severity="review", description="Server event handler reference."},
    {id="SERVER_CALLBACK", pattern="%.onserverinvoke%s*=", severity="review", description="Server callback reference."},
    {id="WEBHOOK_URL", pattern="discord%.com/api/webhooks", severity="critical", description="CRITICAL: Discord webhook URL. Classic exfiltration endpoint."},
    {id="WEBHOOK_DISCORD", pattern="discord%.gg/", severity="review", description="Discord invite link inside script."},
    {id="EXTERNAL_URL", pattern="https?://[%w%.%-]+", severity="info", description="External URL reference. Review if unexpected."},
}

-- === İMZA TABLOLARI ===
local KNOWN_BACKDOOR_REMOTE_NAMES = {
    "backdoor", "c00lkidd", "lalol", "lalolhub", "adminpanel",
    "execute", "loadstring", "exploit",
}

local IGNORED_REMOTE_PARENTS = {
    DefaultChatSystemChatEvents = true,
    DefaultSoundEvents = true,
    RobloxReplicatedStorage = true,
    HDAdminClient = true,
    __FUNCTION = true,
}

local IGNORED_REMOTE_NAMES = {
    AddCharacterLoadedEvent = true,
    CharacterLoaded = true,
}

local KNOWN_BACKDOOR_ASSET_IDS = {
    "6666666", "171016405", "1463182045",
}

local SAFE_REMOTE_PARENTS = {
    DefaultChatSystemChatEvents = true,
    DefaultSoundEvents = true,
    HDAdminClient = true,
    RobloxReplicatedStorage = true,
}

-- === OBSERVATION ENGINE ===
local function newBehavior(recentLimit,priorityLimit,otherLimit)
    return {
        groups={},counts={added=0,removed=0},
        recent={},recentLimit=recentLimit or 120,
        priorityLimit=priorityLimit or 300,otherLimit=otherLimit or 700,
        priorityGroups=0,otherGroups=0,ungroupedEvents=0,capacityEvents=0
    }
end
local function categoryFor(class)
    if class=="LocalScript" or class=="ModuleScript" or class=="Script" then return "script" end
    if class=="RemoteEvent" or class=="RemoteFunction" or class=="UnreliableRemoteEvent" then return "remote" end
    return "other"
end
local function keepRecent(list,value,limit)
    list[#list+1]=value
    if #list>limit then table.remove(list,1) end
end
local function median(values)
    if #values==0 then return nil end
    local copy={}
    for i,value in ipairs(values) do copy[i]=value end
    table.sort(copy)
    local i=math.floor((#copy+1)/2)
    return (copy[i]+copy[math.floor(#copy/2)+1])/2
end
local function roundMs(value)
    if value==nil then return nil end
    return math.floor(value*1000+0.5)/1000
end
local function observe(engine,event,prior)
    engine.counts[event.event]=engine.counts[event.event]+1
    local category=categoryFor(event.class)
    local paired=event.event=="removed" and type(prior)=="table" and prior.groupKey~=nil
    local key=paired and prior.groupKey or (event.path and (event.class.."\0"..event.path))
    local group=key and engine.groups[key] or nil
    if not group and key and not paired then
        local priority=category~="other"
        local allowed=(priority and engine.priorityGroups<engine.priorityLimit)
            or (not priority and engine.otherGroups<engine.otherLimit)
        if allowed then
            group={key=key,path=event.path,name=event.name,class=event.class,category=category,
                first=event.secondsSinceWatch,last=event.secondsSinceWatch,
                added=0,removed=0,pairs=0,unpairedRemovals=0,changedRemovalPaths=0,
                lifetimes={},gaps={}}
            engine.groups[key]=group
            if priority then engine.priorityGroups=engine.priorityGroups+1
            else engine.otherGroups=engine.otherGroups+1 end
        else
            engine.capacityEvents=engine.capacityEvents+1
        end
    end
    if not group then
        engine.ungroupedEvents=engine.ungroupedEvents+1
    else
        group.last=event.secondsSinceWatch
        if event.sourceStatus then group.lastSourceStatus=event.sourceStatus end
        if event.event=="added" then
            group.added=group.added+1
            if group.lastAdded~=nil then
                keepRecent(group.gaps,math.max(0,event.secondsSinceWatch-group.lastAdded),24)
            end
            group.lastAdded=event.secondsSinceWatch
        else
            group.removed=group.removed+1
            if paired and type(prior.started)=="number" and prior.started<=event.secondsSinceWatch then
                group.pairs=group.pairs+1
                local elapsed=event.secondsSinceWatch-prior.started
                keepRecent(group.lifetimes,elapsed,24)
                event.visibleSeconds=roundMs(elapsed)
                event.additionPath=prior.path
                if event.path and event.path~=prior.path then
                    group.changedRemovalPaths=group.changedRemovalPaths+1
                end
            else
                group.unpairedRemovals=group.unpairedRemovals+1
            end
        end
    end
    keepRecent(engine.recent,event,engine.recentLimit)
    if event.event=="added" then
        return {path=event.path,started=event.secondsSinceWatch,groupKey=group and group.key or nil}
    end
    return nil
end
local function observationRows(engine,limit)
    local rows={}
    local repeated,scriptGroups,remoteGroups=0,0,0
    for _,g in pairs(engine.groups) do
        local cyclic=g.added>=2 and g.pairs>=2
        if cyclic then repeated=repeated+1 end
        if g.category=="script" then scriptGroups=scriptGroups+1 end
        if g.category=="remote" then remoteGroups=remoteGroups+1 end
        rows[#rows+1]={path=g.path,name=g.name,class=g.class,category=g.category,
            classification=cyclic and "repeated_lifecycle" or (g.category=="script" and "script_lifecycle" or (g.category=="remote" and "remote_lifecycle" or "object_lifecycle")),
            added=g.added,removed=g.removed,pairedLifetimes=g.pairs,
            unpairedRemovals=g.unpairedRemovals,changedRemovalPaths=g.changedRemovalPaths,
            firstSeconds=g.first,lastSeconds=g.last,
            medianVisibleSeconds=roundMs(median(g.lifetimes)),lifetimeSampleCount=#g.lifetimes,
            medianArrivalGapSeconds=roundMs(median(g.gaps)),gapSampleCount=#g.gaps,
            lastSourceStatus=g.lastSourceStatus,repeated=cyclic}
    end
    local function rank(row)
        if row.category~="other" then return row.repeated and 0 or 1 end
        return row.repeated and 2 or 3
    end
    table.sort(rows,function(a,b)
        local ap,bp=rank(a),rank(b)
        if ap~=bp then return ap<bp end
        if a.lastSeconds~=b.lastSeconds then return a.lastSeconds>b.lastSeconds end
        if a.path~=b.path then return a.path<b.path end
        return a.class<b.class
    end)
    local total=#rows
    if limit then
        while #rows>limit do rows[#rows]=nil end
    end
    return {groups=rows,groupCount=total,repeatedGroups=repeated,scriptGroups=scriptGroups,remoteGroups=remoteGroups,
        omittedGroups=total-#rows,ungroupedEvents=engine.ungroupedEvents,capacityEvents=engine.capacityEvents,
        retainedEvents=#engine.recent,totalEvents=engine.counts.added+engine.counts.removed}
end

-- === BEHAVIOR TESTS ===
local function checkBehavior()
    local tests={}
    local function event(e,action,t,class,name,path,prior)
        return observe(e,{event=action,secondsSinceWatch=t,class=class,name=name,path=path},prior)
    end
    tests[1]=function()
        local e=newBehavior()
        local path="mock.voice"
        local t={1.685,6.736,11.869,16.93,21.067,27.133,33.266,39.331,43.464,49.53,53.65}
        local state=nil
        for i,value in ipairs(t) do
            if i%2==1 then state=event(e,"added",value,"Sound","Voice",path)
            else event(e,"removed",value,"Sound","Voice",path,state); state=nil end
            if i==2 then event(e,"added",7.882,"LocalScript","Camera","mock.camera") end
        end
        local summary=observationRows(e)
        local sound=nil
        for _,row in ipairs(summary.groups) do if row.class=="Sound" then sound=row end end
        return sound and sound.pairedLifetimes==5 and sound.repeated and sound.added==6
            and sound.removed==5 and sound.medianVisibleSeconds==6.065
            and sound.medianArrivalGapSeconds==10.186
            and summary.scriptGroups==1 and summary.repeatedGroups==1
    end
    tests[2]=function()
        local e=newBehavior()
        local a=event(e,"added",0,"Sound","A","mock.same")
        local b=event(e,"added",1,"Sound","A","mock.same")
        event(e,"removed",2,"Sound","A","mock.same",b)
        event(e,"removed",4,"Sound","A","mock.same",a)
        local r=observationRows(e).groups[1]
        return r.pairedLifetimes==2 and r.medianVisibleSeconds==2.5
    end
    tests[3]=function()
        local e=newBehavior()
        event(e,"removed",1,"Script","Existing","mock.existing",true)
        local r=observationRows(e).groups[1]
        return r.unpairedRemovals==1 and r.pairedLifetimes==0 and r.medianVisibleSeconds==nil
    end
    tests[4]=function()
        local e=newBehavior()
        event(e,"removed",1,"Sound","Unknown",nil,true)
        event(e,"removed",2,"Sound","Unknown",nil,true)
        return observationRows(e).groupCount==0 and e.ungroupedEvents==2
    end
    tests[5]=function()
        local e=newBehavior(2,1,1)
        event(e,"added",0,"Sound","A","mock.a")
        event(e,"added",1,"Sound","B","mock.b")
        event(e,"added",2,"LocalScript","S","mock.s")
        event(e,"added",3,"RemoteEvent","R","mock.r")
        return observationRows(e).groupCount==2 and e.capacityEvents==2 and #e.recent==2 and e.recent[1].secondsSinceWatch==2
    end
    tests[6]=function()
        local e=newBehavior()
        local a=event(e,"added",1,"RemoteEvent","R","mock.old")
        event(e,"removed",4,"RemoteEvent","R","mock.new",a)
        local r=observationRows(e).groups[1]
        return r.path=="mock.old" and r.pairedLifetimes==1 and r.changedRemovalPaths==1 and r.medianVisibleSeconds==3
    end
    tests[7]=function()
        local e=newBehavior()
        event(e,"added",1,"Sound","S","mock.sound")
        event(e,"added",2,"Sound","S","mock.sound")
        event(e,"added",3,"Sound","S","mock.sound")
        return not observationRows(e).groups[1].repeated
    end
    tests[8]=function()
        local e=newBehavior()
        event(e,"added",1,"LocalScript","S","mock.script")
        event(e,"added",2,"RemoteFunction","R","mock.remote")
        local r=observationRows(e,1)
        return r.groupCount==2 and r.omittedGroups==1 and r.scriptGroups==1 and r.remoteGroups==1
    end
    local passed,failed=0,{}
    for i,test in ipairs(tests) do
        local ok,result=pcall(test)
        if ok and result then passed=passed+1 else failed[#failed+1]=i end
    end
    return {passed=passed,total=#tests,failed=failed}
end
local behavior=newBehavior()
local behaviorTest=checkBehavior()

local function pathOf(obj)
    local parts = {}
    local current = obj
    while current and current ~= game do
        table.insert(parts, 1, "[" .. string.format("%q", current.Name) .. "]")
        current = current.Parent
    end
    return "game" .. table.concat(parts)
end

local function isRemote(obj)
    return obj:IsA("RemoteEvent") or obj:IsA("RemoteFunction") or obj:IsA("UnreliableRemoteEvent")
end

-- === MASK + ANALYZE ===
local function mask(source)
    local out={}
    local i,start=1,1
    local n=#source
    local function longOpen(at)
        if source:byte(at)~=91 then return nil end
        local j=at+1
        while source:byte(j)==61 do j+=1 end
        if source:byte(j)==91 then
            return j+1, j-at-1
        end
        return nil
    end
    local function appendMasked(first,last)
        if first>start then table.insert(out,source:sub(start,first-1)) end
        table.insert(out,(source:sub(first,last):gsub("[^\r\n]"," ")))
        start=last+1
        i=start
    end
    while i<=n do
        local c=source:byte(i)
        if c==45 and source:byte(i+1)==45 then
            local after,equals=longOpen(i+2)
            if after then
                local _,last=source:find("]"..string.rep("=",equals).."]",after,true)
                appendMasked(i,last or n)
            else
                local last=(source:find("\n",i+2,true) or (n+1))-1
                appendMasked(i,last)
            end
        elseif c==34 or c==39 or c==96 then
            local j=i+1
            while j<=n do
                local b=source:byte(j)
                if b==92 then j+=2
                elseif b==c then break
                else j+=1 end
            end
            appendMasked(i,math.min(j,n))
        elseif c==91 then
            local after,equals=longOpen(i)
            if after then
                local _,last=source:find("]"..string.rep("=",equals).."]",after,true)
                appendMasked(i,last or n)
            else
                i+=1
            end
        else
            i+=1
        end
    end
    if start<=n then table.insert(out,source:sub(start)) end
    return table.concat(out)
end

local function linesOf(source)
    local result={1}
    for pos in source:gmatch("()\n") do table.insert(result,pos+1) end
    return result
end
local function lineAt(lines,pos)
    local lo,hi=1,#lines
    while lo<hi do
        local mid=math.floor((lo+hi+1)/2)
        if lines[mid]<=pos then lo=mid else hi=mid-1 end
    end
    return lo
end
local function analyzeSource(source)
    if not source:find("%S") then return {}, "empty" end
    local masked=mask(source)
    if not masked:find("%S") then return {}, "no_tokens" end
    local code=string.lower(masked)
    local lines=linesOf(source)
    local findings,seen={},{}
    for _,rule in ipairs(rules) do
        local offset=1
        while #findings<100 do
            local first,last=code:find(rule.pattern,offset)
            if not first then break end
            local line=lineAt(lines,first)
            local key=rule.id..":"..line
            if not seen[key] then
                seen[key]=true
                table.insert(findings,{id=rule.id,severity=rule.severity,line=line,reason=rule.description})
            end
            offset=math.max(first+1,last+1)
        end
    end
    return findings,"readable"
end

-- === RULE TESTS (düzeltildi) ===
local function checkRules()
    local cases={
        {source="  \t\n ",expected=0,status="empty"},
        {source="-- loadstring(fake)\n-- require(123456)",expected=0,status="no_tokens"},
        {source="local text = 'loadstring(fake)'",expected=0,status="readable"},
        {source="local answer = 42",expected=0,status="readable"},
        {source="local x = loadstring\n (value)",expected=1,status="readable",id="DYNAMIC_CODE"},
        {source="local x = require(123456)",expected=1,status="readable",id="ASSET_REQUIRE"},
        {source="require(123456).load('x')",expected=3,status="readable"},  -- DÜZELTİLDİ: 2 -> 3
        {source="require(6666666)",expected=2,status="readable"},
    }
    local passed=0
    for _,case in ipairs(cases) do
        local ok,items,state=pcall(analyzeSource,case.source)
        if ok and state==case.status and #items==case.expected and (not case.id or items[1].id==case.id) then
            passed+=1
        end
    end
    return {passed=passed,total=#cases}
end
local ruleTest=checkRules()

-- === İMZA KONTROLLERİ ===
local function checkBackdoorSignatures()
    local findings = {}
    local rs = game:GetService("ReplicatedStorage")
    local placeId = game.PlaceId

    if placeId and placeId > 0 then
        local lalolName = "lh" .. tostring(placeId / 6666 * 1337 * placeId)
        local found = rs:FindFirstChild(lalolName)
        if found then
            table.insert(findings, {
                id = "LALOL_BACKDOOR_REMOTE", severity = "critical",
                path = pathOf(found),
                reason = "LALOL Hub backdoor remote signature in ReplicatedStorage",
            })
        end
    end

    for _, obj in ipairs(game:GetDescendants()) do
        if isRemote(obj) then
            local parentName = obj.Parent and obj.Parent.Name or ""
            local grandParentName = obj.Parent and obj.Parent.Parent and obj.Parent.Parent.Name or ""
            local isIgnoredParent = IGNORED_REMOTE_PARENTS[parentName]
                or IGNORED_REMOTE_PARENTS[grandParentName]
                or IGNORED_REMOTE_NAMES[obj.Name]

            if not isIgnoredParent then
                local lower = string.lower(obj.Name)
                for _, known in ipairs(KNOWN_BACKDOOR_REMOTE_NAMES) do
                    if lower == known then
                        table.insert(findings, {
                            id = "KNOWN_BACKDOOR_REMOTE_NAME", severity = "review",
                            path = pathOf(obj),
                            reason = "Remote name matches known backdoor pattern: " .. known,
                        })
                        break
                    end
                end
            end
        end
    end

    for _, obj in ipairs(game:GetDescendants()) do
        if obj:IsA("LuaSourceContainer") then
            local ok, src = pcall(function() return obj.Source end)
            if ok and type(src) == "string" then
                for _, assetId in ipairs(KNOWN_BACKDOOR_ASSET_IDS) do
                    if src:find("require%s*%(%s*" .. assetId .. "%s*%)") then
                        table.insert(findings, {
                            id = "KNOWN_BACKDOOR_ASSET", severity = "critical",
                            path = pathOf(obj),
                            reason = "References known backdoor asset ID: " .. assetId,
                        })
                        break
                    end
                end
            end
        end
    end

    for _, obj in ipairs(game:GetDescendants()) do
        if obj:IsA("StringValue") and type(obj.Value) == "string" and #obj.Value > 0 and #obj.Value < 50000 then
            local v = obj.Value
            if v:find("require%s*%(%s*%d+%s*%)")
               or v:find("loadstring%s*%(")
               or v:find("HttpGet%s*%(")
               or v:find("string%s*%.%s*char")
               or v:find("FireServer")
               or v:find("InvokeServer") then
                table.insert(findings, {
                    id = "HIDDEN_PAYLOAD_STRING", severity = "critical",
                    path = pathOf(obj),
                    reason = "StringValue contains code-like content (possible hidden payload)",
                })
            end
        end
    end

    return findings
end

-- === DAVRANIŞSAL PROBE (marker watcher ile güçlendirildi) ===
local PROBE_PREFIX = "_bs_probe_"

local function probeRemotes()
    local findings = {}
    local remotes = {}
    local seen = {}

    for _, obj in ipairs(game:GetDescendants()) do
        if isRemote(obj) and not seen[obj] then
            seen[obj] = true
            local parentName = obj.Parent and obj.Parent.Name or ""
            local grandParentName = obj.Parent and obj.Parent.Parent and obj.Parent.Parent.Name or ""
            if SAFE_REMOTE_PARENTS[parentName] or SAFE_REMOTE_PARENTS[grandParentName] then
                -- atla
            elseif obj.Name == "__FUNCTION" then
                -- Adonis filter
            else
                table.insert(remotes, obj)
            end
        end
    end

    -- Marker watcher: probe penceresinde yaratılan her _bs_probe_ objesini yakala
    -- (Backdoor marker'ı yaratıp hemen silse bile buradan yakalanır)
    local markersSeen = {}
    local markerConn = game.DescendantAdded:Connect(function(obj)
        if closed then return end
        if obj.Name and obj.Name:sub(1, 10) == PROBE_PREFIX then
            markersSeen[obj.Name] = obj
        end
    end)

    -- Payload gönder
    local probed = {}
    local sent = 0
    for i, remote in ipairs(remotes) do
        if closed then break end
        local marker = PROBE_PREFIX .. i .. "_" .. math.random(100000, 999999)
        local payloads = {
            "a=Instance.new('Model',workspace)a.Name='" .. marker .. "'",
            "local _m=Instance.new('Model');_m.Name='" .. marker .. "';_m.Parent=workspace",
        }
        local fired = false
        for _, payload in ipairs(payloads) do
            local ok = pcall(function()
                if remote:IsA("RemoteEvent") then
                    remote:FireServer(payload)
                elseif remote:IsA("RemoteFunction") then
                    task.spawn(function()
                        pcall(function() remote:InvokeServer(payload) end)
                    end)
                end
            end)
            if ok then
                sent = sent + 1
                fired = true
            end
        end
        if fired then
            probed[marker] = remote
        end
        if i % 5 == 0 then
            if status then status.Text = "Probing remotes " .. i .. " / " .. #remotes end
            task.wait()
        end
    end

    -- 10 saniye boyunca bekle (20 x 0.5s)
    for iteration = 1, 20 do
        if closed then break end
        task.wait(0.5)
    end

    markerConn:Disconnect()

    -- Bulunan marker'ları işle
    for markerName, obj in pairs(markersSeen) do
        local foundRemote = nil
        for marker, remote in pairs(probed) do
            if markerName:find(marker, 1, true) then
                foundRemote = remote
                break
            end
        end
        pcall(function() obj:Destroy() end)
        if foundRemote then
            local rpath = "unknown"
            pcall(function() rpath = pathOf(foundRemote) end)
            table.insert(findings, {
                id = "BEHAVIORAL_BACKDOOR", severity = "critical",
                path = rpath,
                reason = "CONFIRMED: Remote executed arbitrary Lua code. This is a backdoor.",
            })
            probeResults[foundRemote] = true
        else
            table.insert(findings, {
                id = "BEHAVIORAL_BACKDOOR_UNKNOWN", severity = "critical",
                path = markerName,
                reason = "Unknown source created probe marker. Manual review needed.",
            })
        end
    end

    -- Son bir FindFirstChild kontrolü (watcher kaçırmış olabilir)
    for marker, remote in pairs(probed) do
        if not markersSeen[marker] then
            local f = game:FindFirstChild(marker, true)
            if f then
                pcall(function() f:Destroy() end)
                local rpath = "unknown"
                pcall(function() rpath = pathOf(remote) end)
                table.insert(findings, {
                    id = "BEHAVIORAL_BACKDOOR", severity = "critical",
                    path = rpath,
                    reason = "CONFIRMED: Remote executed arbitrary Lua code (final scan).",
                })
                probeResults[remote] = true
            end
        end
    end

    return findings, {
        totalRemotes = #remotes,
        sentPayloads = sent,
        markersTracked = (function()
            local n = 0
            for _ in pairs(probed) do n = n + 1 end
            return n
        end)(),
        markersSeenCount = (function()
            local n = 0
            for _ in pairs(markersSeen) do n = n + 1 end
            return n
        end)(),
        markersFound = #findings,
    }
end

-- === INSPECT + EXCLUDED (ConfirmProbe hariç tutuldu) ===
local function excluded(obj)
    local cur = obj
    while cur and cur ~= game and cur ~= player do
        if cur == gui then return true end
        local ok, isGui = pcall(function() return cur:IsA("ScreenGui") end)
        if ok and isGui then
            local n = cur.Name
            if n == "ConfirmProbe" or n == "BloxSentinelClient" then return true end
        end
        cur = cur.Parent
    end
    return false
end

local function inspect(obj)
    if excluded(obj) then return nil end
    local remote = isRemote(obj)
    local scriptObject = obj:IsA("LuaSourceContainer")
    if not remote and not scriptObject then return nil end
    local item = {name=obj.Name, path=pathOf(obj), class=obj.ClassName, kind=remote and "remote" or "script", findings={}}
    if remote then
        item.sourceStatus = "not_applicable"
        item.note = "Remote exists; not proof of a vulnerability. Server handler not visible from client."
    else
        local ok, source = pcall(function() return obj.Source end)
        if ok and type(source) == "string" then
            item.sourceBytes=#source
            local sample=source:sub(1,MAX_SOURCE)
            local findings,state=analyzeSource(sample)
            item.findings=findings
            item.sourceStatus=state
            if state=="readable" then
                item.analyzedBytes=#sample
                if #source>MAX_SOURCE then item.sourceStatus="truncated" end
            elseif state=="empty" then
                item.note="Source is empty or whitespace. No code could be inspected."
            else
                item.note="No tokens outside comments/literals in sampled source. Could be a placeholder; not assessed."
            end
            item.sourceTruncated=#source>MAX_SOURCE
        else
            item.sourceStatus = "unavailable"
            item.note = "Source is restricted in this execution context."
        end
    end
    return item
end

local function recount()
    if not statsDirty then return end
    statsDirty=false
    stats.signals=0
    stats.criticals=0
    stats.remotes,stats.scripts,stats.readable,stats.skipped,stats.truncated=0,0,0,0,0
    stats.empty,stats.noTokens,stats.sourceBytes,stats.analyzedBytes=0,0,0,0
    for _, record in pairs(records) do
        stats.signals+=#record.findings
        for _, f in ipairs(record.findings) do
            if f.severity == "critical" then stats.criticals += 1 end
        end
        if record.kind == "remote" then
            stats.remotes += 1
        elseif record.kind == "backdoor" then
            -- ayrı sayılır
        else
            stats.scripts += 1
            stats.sourceBytes+=record.sourceBytes or 0
            stats.analyzedBytes+=record.analyzedBytes or 0
            if record.sourceStatus=="unavailable" then
                stats.skipped+=1
            elseif record.sourceStatus=="empty" then
                stats.empty+=1
            elseif record.sourceStatus=="no_tokens" then
                stats.noTokens+=1
            else
                stats.readable+=1
                if record.sourceStatus=="truncated" then stats.truncated+=1 end
            end
        end
    end
end

-- === RECORDS / SNAPSHOT / BASELINE ===
local function orderedRecords()
    local result = {}
    for _, record in pairs(records) do table.insert(result, record) end
    table.sort(result, function(a,b)
        local function priority(record)
            local best = 0
            for _, finding in ipairs(record.findings) do
                if finding.severity == "critical" then return 3 end
                if finding.severity == "review" and best < 2 then best = 2 end
            end
            if #record.findings > 0 and best < 1 then best = 1 end
            return best
        end
        local ap,bp=priority(a),priority(b)
        if ap ~= bp then return ap > bp end
        if #a.findings ~= #b.findings then return #a.findings > #b.findings end
        if a.path ~= b.path then return a.path < b.path end
        return a.class < b.class
    end)
    return result
end

local function refreshRecords()
    local changed=false
    for obj,record in pairs(records) do
        if typeof(obj) == "Instance" then
            if obj:IsDescendantOf(game) then
                local newPath=pathOf(obj)
                if newPath~=record.path or obj.Name~=record.name then
                    record.name=obj.Name
                    record.path=newPath
                    changed=true
                end
            else
                records[obj]=nil
                changed=true
            end
        end
    end
    if changed then
        statsDirty=true
        inventoryRevision+=1
    end
end

local BASELINE_FORMAT="BloxSentinel-reference-1"
local BASELINE_MAX_ROWS=120000
local BASELINE_MAX_BYTES=14000000
local coverageStates={readable=true,truncated=true,empty=true,no_tokens=true,unavailable=true,not_applicable=true,unknown=true}
local function inventoryKey(class,path)
    return class.."\0"..path
end
local function newSnapshotRow(class,path)
    return {class=class,path=path,kind=categoryFor(class),count=0,coverage={}}
end
local function snapshotFromInventory(inventory)
    local result={}
    for _,record in pairs(inventory) do
        local key=inventoryKey(record.class,record.path)
        local row=result[key]
        if not row then
            row=newSnapshotRow(record.class,record.path)
            result[key]=row
        end
        row.count=row.count+1
        local state=coverageStates[record.sourceStatus] and record.sourceStatus or "unknown"
        row.coverage[state]=(row.coverage[state] or 0)+1
    end
    return result
end
local function sortedSnapshot(map)
    local rows={}
    for _,row in pairs(map) do rows[#rows+1]=row end
    table.sort(rows,function(a,b)
        if a.path~=b.path then return a.path<b.path end
        return a.class<b.class
    end)
    return rows
end
local function isWhole(value)
    return type(value)=="number" and value>=0 and value<=9007199254740991 and value==math.floor(value)
end
local function validateReference(value)
    if type(value)~="table" or value.format~=BASELINE_FORMAT or type(value.rows)~="table" then
        return nil,"Invalid reference format. Use Copy in the Baseline panel."
    end
    if not isWhole(value.placeId) or not isWhole(value.gameId) or type(value.capturedAtUTC)~="string"
        or #value.capturedAtUTC>80 or #value.rows>BASELINE_MAX_ROWS then
        return nil,"Invalid reference metadata or too many rows."
    end
    local result,total,rowsVisited={},0,0
    for key in pairs(value.rows) do
        if not isWhole(key) or key<1 or key>#value.rows then return nil,"Reference rows must be an array." end
        rowsVisited=rowsVisited+1
    end
    if rowsVisited~=#value.rows then return nil,"Reference rows are incomplete." end
    for _,row in ipairs(value.rows) do
        if type(row)~="table" or type(row.class)~="string" or categoryFor(row.class)=="other"
            or type(row.path)~="string" or #row.path<1 or #row.path>8192
            or not isWhole(row.count) or row.count<1 or row.count>10000000 or type(row.coverage)~="table" then
            return nil,"Invalid reference row."
        end
        local key=inventoryKey(row.class,row.path)
        if result[key] then return nil,"Duplicate path/class row in reference." end
        local clean=newSnapshotRow(row.class,row.path)
        clean.count=row.count
        local sum=0
        for state,count in pairs(row.coverage) do
            if not coverageStates[state] or not isWhole(count) or count>row.count then
                return nil,"Invalid source coverage values."
            end
            sum=sum+count
            if count>0 then clean.coverage[state]=count end
        end
        if sum~=row.count then return nil,"Reference source counts do not match inventory." end
        total=total+row.count
        if total>10000000 then return nil,"Reference instance count exceeds limit." end
        result[key]=clean
    end
    return result,{capturedAtUTC=value.capturedAtUTC,placeId=value.placeId,gameId=value.gameId,rows=#value.rows,instances=total}
end
local function sameCoverage(a,b)
    for state in pairs(coverageStates) do
        if (a[state] or 0)~=(b[state] or 0) then return false end
    end
    return true
end
local function compareReferences(reference,current)
    local result={added={},removed={},coverageChanged={},rows={},unchangedPaths=0,
        addedInstances=0,removedInstances=0}
    local function change(action,old,new,count)
        local row=new or old
        local item={change=action,class=row.class,path=row.path,kind=row.kind,count=count,
            previousCount=old and old.count or 0,currentCount=new and new.count or 0,
            previousCoverage=old and old.coverage or {},currentCoverage=new and new.coverage or {}}
        result.rows[#result.rows+1]=item
        result[action][#result[action]+1]=item
    end
    for key,new in pairs(current) do
        local old=reference[key]
        local delta=new.count-(old and old.count or 0)
        if delta>0 then
            change("added",old,new,delta)
            result.addedInstances=result.addedInstances+delta
        elseif delta==0 then
            if sameCoverage(old.coverage,new.coverage) then result.unchangedPaths=result.unchangedPaths+1
            else change("coverageChanged",old,new,0) end
        end
    end
    for key,old in pairs(reference) do
        local new=current[key]
        local delta=old.count-(new and new.count or 0)
        if delta>0 then
            change("removed",old,new,delta)
            result.removedInstances=result.removedInstances+delta
        end
    end
    local function less(a,b)
        if a.kind~=b.kind then return a.kind=="remote" end
        if a.change~=b.change then return a.change<b.change end
        if a.path~=b.path then return a.path<b.path end
        return a.class<b.class
    end
    table.sort(result.rows,less)
    table.sort(result.added,less)
    table.sort(result.removed,less)
    table.sort(result.coverageChanged,less)
    return result
end
local function referenceSummary(result)
    if not result then return nil end
    return {capturedAtUTC=result.capturedAtUTC,referencePlaceId=result.referencePlaceId,
        differentPlace=result.differentPlace,referencePaths=result.referencePaths,
        addedPaths=#result.added,removedPaths=#result.removed,coverageChangedPaths=#result.coverageChanged,
        addedInstances=result.addedInstances,removedInstances=result.removedInstances,unchangedPaths=result.unchangedPaths}
end
local function checkReference()
    local function make(class,path,state)
        return {class=class,path=path,sourceStatus=state}
    end
    local ref=snapshotFromInventory({make("RemoteEvent","demo.r","not_applicable"),
        make("Script","demo.s","empty"),make("Script","demo.s","empty"),make("LocalScript","demo.old","empty")})
    local current=snapshotFromInventory({make("RemoteEvent","demo.r","not_applicable"),
        make("Script","demo.s","empty"),make("LocalScript","demo.new","empty")})
    local tests={
        function()
            local d=compareReferences(ref,current)
            return d.addedInstances==1 and d.removedInstances==2 and #d.added==1 and #d.removed==2 and d.unchangedPaths==1
        end,
        function()
            local a=snapshotFromInventory({make("ModuleScript","demo.m","empty")})
            local b=snapshotFromInventory({make("ModuleScript","demo.m","readable")})
            local d=compareReferences(a,b)
            return #d.coverageChanged==1 and #d.added==0 and #d.removed==0
        end,
        function()
            local d=compareReferences(ref,ref)
            return #d.rows==0 and d.unchangedPaths==3
        end,
        function()
            local map,meta=validateReference({format=BASELINE_FORMAT,placeId=1,gameId=2,capturedAtUTC="sample",rows=sortedSnapshot(ref)})
            return map~=nil and meta.rows==3 and meta.instances==4 and #compareReferences(ref,map).rows==0
        end,
        function()
            local row=sortedSnapshot(ref)[1]
            return validateReference({format=BASELINE_FORMAT,placeId=1,gameId=2,capturedAtUTC="sample",rows={row,row}})==nil
        end,
        function()
            local row={class="Script",path="demo.bad",count=2,coverage={empty=1}}
            return validateReference({format=BASELINE_FORMAT,placeId=1,gameId=2,capturedAtUTC="sample",rows={row}})==nil
        end,
        function()
            return validateReference({format="wrong",rows={}})==nil
        end
    }
    local passed,failed=0,{}
    for i,test in ipairs(tests) do
        local ok,value=pcall(test)
        if ok and value then passed=passed+1 else failed[#failed+1]=i end
    end
    return {passed=passed,total=#tests,failed=failed}
end
local referenceTest=checkReference()
local baselineMeta=nil
local baselineRevision=0
local function snapshot()
    return snapshotFromInventory(records)
end
local function compareSnapshot()
    if not baseline then return nil end
    local result=compareReferences(baseline,snapshot())
    result.capturedAtUTC=baselineMeta.capturedAtUTC
    result.referencePlaceId=baselineMeta.placeId
    result.differentPlace=baselineMeta.placeId~=game.PlaceId or baselineMeta.gameId~=game.GameId
    result.referencePaths=baselineMeta.rows
    result.note="Reference is user-selected, not verified clean."
    return result
end

-- === RAPOR ===
local function makeReport()
    recount()
    local report = {
        tool="BloxSentinel Client", version=VERSION,
                timestampUTC=os.date("!%Y-%m-%dT%H:%M:%SZ"),
        placeId=game.PlaceId, gameId=game.GameId,
        scope="client-visible instances only + signature + behavioral probe",
        confirmation="UNKNOWN: server source is not assessed by this tool.",
        findingInterpretation=stats.readable==0 and "No source was readable; zero findings is unassessed." or "Only accessible source was analyzed.",
        limitations={"Server-only descendants and handlers are not accessible.", "Source checks are lexical heuristics.", "Behavioral probe fires remotes; only run on authorized games."},
        counts=table.clone(stats), inventory=orderedRecords(),
        probeResults=(function()
            local r = {}
            for remote in pairs(probeResults) do
                table.insert(r, pathOf(remote))
            end
            return r
        end)(),
        probeDiagnostics=probeDiagnostics,
        coverage={
            completeClientSource=stats.readable-stats.truncated,
            partialClientSource=stats.truncated,
            inaccessibleClientSource=stats.skipped,
            emptyClientSource=stats.empty,
            noVisibleTokens=stats.noTokens,
            returnedSourceBytes=stats.sourceBytes,
            analyzedSourceBytes=stats.analyzedBytes,
            syntheticRuleTest=ruleTest,
            serverCoverage="not available"
        },
        baselineComparison=(function()
            local result=compareSnapshot()
            if result then result.rows=nil end
            return result
        end)(),
        referenceTest=referenceTest,
        behaviorTest=behaviorTest,
        observations=observationRows(behavior),
        objectChanges={counts=table.clone(behavior.counts),recent=table.clone(behavior.recent),limit=behavior.recentLimit},
        observationLimitations="Client-visible changes after the most recent completed scan."
    }
    return HttpService:JSONEncode(report)
end

-- === UI ===
local function create(class, parent, props)
    local value = Instance.new(class)
    for k,v in pairs(props or {}) do value[k] = v end
    value.Parent = parent
    return value
end
local function corner(parent, radius)
    create("UICorner", parent, {CornerRadius=UDim.new(0,radius)})
end
local function label(parent, props)
    local defaults={BackgroundTransparency=1, TextColor3=Color3.fromRGB(225,232,244), Font=Enum.Font.Gotham, TextSize=13, TextXAlignment=Enum.TextXAlignment.Left}
    for k,v in pairs(props) do defaults[k]=v end
    return create("TextLabel",parent,defaults)
end
local function button(parent, text, x, w)
    local b=create("TextButton",parent,{Text=text,Position=UDim2.new(x,0,0,0),Size=UDim2.new(w,-5,1,0),BackgroundColor3=Color3.fromRGB(39,55,77),TextColor3=Color3.fromRGB(235,242,255),Font=Enum.Font.GothamSemibold,TextSize=12,AutoButtonColor=true})
    corner(b,6)
    return b
end

local function updateStatus()
    if not status or closed or busy then return end
    recount()
    local state=running and "Watching" or "Ready"
    local countText=string.format("%s | %d objects | %d remotes | %d scripts",
        state,stats.objects,stats.remotes,stats.scripts)
    local cover=string.format("Source: %d assessed | %d empty | %d denied | %d bytes",
        stats.readable,stats.empty,stats.skipped,stats.analyzedBytes)
    local detail=string.format("Signals: %d | Critical: %d | Backdoors: %d | Tests %d/%d %d/%d %d/%d | Errors: %d",
        stats.signals,stats.criticals,stats.backdoors,ruleTest.passed,ruleTest.total,
        behaviorTest.passed,behaviorTest.total,referenceTest.passed,referenceTest.total,stats.errors)
    status.Text=countText.."\n"..cover.."\n"..detail
end
local function showEmpty(text)
    local row=create("Frame",list,{Size=UDim2.new(1,-9,0,85),BackgroundTransparency=1})
    label(row,{Text=text,Size=UDim2.fromScale(1,1),TextWrapped=true,TextYAlignment=Enum.TextYAlignment.Top})
end
local function displaySource(state)
    local names={
        empty="UNASSESSED / Empty source",
        no_tokens="UNASSESSED / No code tokens",
        unavailable="UNASSESSED / Access denied",
        truncated="PARTIAL / Code sample",
        readable="Code analyzed",
        not_applicable="Remote inventory"
    }
    return names[state] or "Source status unknown"
end
local function addRow(index,heading,path,detail,tone)
    local row=create("Frame",list,{LayoutOrder=index,Size=UDim2.new(1,-9,0,92),BackgroundColor3=Color3.fromRGB(24,34,49)})
    corner(row,7)
    label(row,{Text=heading,Position=UDim2.fromOffset(10,6),Size=UDim2.new(1,-82,0,17),
        TextTruncate=Enum.TextTruncate.AtEnd,Font=Enum.Font.GothamSemibold,TextColor3=tone or Color3.fromRGB(225,232,244)})
    local copyButton=create("TextButton",row,{Text="Path",Position=UDim2.new(1,-66,0,5),
        Size=UDim2.fromOffset(57,20),BackgroundColor3=Color3.fromRGB(42,64,88),
        TextColor3=Color3.fromRGB(225,232,244),Font=Enum.Font.Gotham,TextSize=11})
    corner(copyButton,4)
    copyButton.Activated:Connect(function()
        if type(setclipboard)=="function" then
            local ok=pcall(setclipboard,path)
            if ok then status.Text="Path copied.";return end
        end
        print("[BloxSentinel path] "..path)
        status.Text="Path printed to output."
    end)
    label(row,{Text=path,Position=UDim2.fromOffset(10,27),Size=UDim2.new(1,-20,0,25),
        TextColor3=Color3.fromRGB(147,181,219),TextWrapped=true,TextYAlignment=Enum.TextYAlignment.Top,TextSize=11})
    label(row,{Text=detail,Position=UDim2.fromOffset(10,55),Size=UDim2.new(1,-20,0,34),
        TextWrapped=true,TextSize=11,TextColor3=Color3.fromRGB(179,192,210),TextYAlignment=Enum.TextYAlignment.Top})
end

local function render(force)
    if closed or busy or not list then return end
    updateStatus()
    local query=string.lower(search.Text)
    local revision=filterMode=="Observations" and (behavior.counts.added+behavior.counts.removed) or inventoryRevision
    local key=filterMode.."\0"..query.."\0"..tostring(revision).."\0"..tostring(baselineRevision)
    if not force and key==lastRenderedKey then return end
    lastRenderedKey=key
    for _,child in ipairs(list:GetChildren()) do
        if child:IsA("Frame") then child:Destroy() end
    end
    local shown,matched=0,0
    if filterMode=="Observations" then
        local summary=observationRows(behavior)
        for _,item in ipairs(summary.groups) do
            local hay=string.lower(item.path.." "..item.class.." "..item.category.." "..item.classification)
            if query=="" or string.find(hay,query,1,true) then
                matched=matched+1
                if shown<LIMIT then
                    shown=shown+1
                    local tag=item.repeated and "Repeated lifecycle" or (item.category=="script" and "Script lifecycle" or (item.category=="remote" and "Remote lifecycle" or "Object lifecycle"))
                    local details={string.format("+%d / -%d | %d paired lifetimes",item.added,item.removed,item.pairedLifetimes)}
                    if item.medianVisibleSeconds then
                        details[#details+1]=string.format("median visible %.2fs",item.medianVisibleSeconds)
                    end
                    if item.medianArrivalGapSeconds then
                        details[#details+1]=string.format("arrival gap %.2fs",item.medianArrivalGapSeconds)
                    end
                    if item.lastSourceStatus then details[#details+1]=displaySource(item.lastSourceStatus) end
                    if item.unpairedRemovals>0 then details[#details+1]=tostring(item.unpairedRemovals).." unpaired" end
                    local tone=item.category=="script" or item.category=="remote"
                    addRow(shown,tag.." | "..item.class.." / "..item.name,item.path,
                        table.concat(details," | "),tone and Color3.fromRGB(159,207,240) or nil)
                end
            end
        end
        if matched==0 then
            showEmpty(query~="" and "No observations match this filter." or
                "Waiting for client-visible changes after the scan.")
        end
        footer.Text=string.format("%d/%d shown | %d repeating paths | %d script groups | %d remote groups | %d ungrouped events",
            shown,matched,summary.repeatedGroups,summary.scriptGroups,summary.remoteGroups,summary.ungroupedEvents)
    elseif filterMode=="Backdoors" then
        local selected={}
        for _,record in pairs(records) do
            local isBackdoor = record.kind == "backdoor"
            if not isBackdoor then
                for _, f in ipairs(record.findings) do
                    if f.severity == "critical" then isBackdoor = true; break end
                end
            end
            if isBackdoor then
                local keep = query == ""
                if not keep then
                    local words = {record.path, record.class, record.sourceStatus or ""}
                    for _, f in ipairs(record.findings) do
                        words[#words+1] = f.id
                        words[#words+1] = f.severity
                    end
                    keep = string.find(string.lower(table.concat(words," ")), query, 1, true) ~= nil
                end
                if keep then selected[#selected+1] = record end
            end
        end
        table.sort(selected, function(a,b)
            if #a.findings ~= #b.findings then return #a.findings > #b.findings end
            if a.path ~= b.path then return a.path < b.path end
            return a.class < b.class
        end)
        matched=#selected
        for i=1,math.min(LIMIT,matched) do
            local record=selected[i]
            local detail = displaySource(record.sourceStatus or "unknown")
            if record.kind == "backdoor" then
                detail = "CONFIRMED BACKDOOR | " .. (record.note or "Remote executed arbitrary code")
            elseif #record.findings > 0 then
                local f = record.findings[1]
                detail = string.format("CRITICAL | %s | %s (+%d more)", f.id, f.reason, #record.findings-1)
            end
            addRow(i, record.class.." | "..record.name, record.path, detail, Color3.fromRGB(255,120,120))
            shown=i
        end
        if matched == 0 then
            showEmpty("No backdoor findings yet. Run Probe to test remotes (fires remotes; own/authorized games only).")
        end
        footer.Text=string.format("%d/%d shown | Critical signals: %d | Confirmed backdoors: %d",
            shown, matched, stats.criticals, stats.backdoors)
    elseif filterMode=="Diff" then
        local result=compareSnapshot()
        if not result then
            showEmpty("No reference captured or imported. Open Baseline to capture this inventory or import a reference from another session.")
            footer.Text="A reference snapshot is required."
        else
            local titles={added="Added / increased",removed="Removed / decreased",coverageChanged="Source visibility changed"}
            for _,item in ipairs(result.rows) do
                local hay=string.lower(item.path.." "..item.class.." "..item.change.." "..item.kind)
                if query=="" or string.find(hay,query,1,true) then
                    matched=matched+1
                    if shown<LIMIT then
                        shown=shown+1
                        local detail=string.format("Reference: %d | Current: %d | %s",item.previousCount,item.currentCount,
                            item.change=="coverageChanged" and "Source availability differs." or "Inventory difference; requires review.")
                        addRow(shown,titles[item.change].." | "..item.class,item.path,detail,Color3.fromRGB(157,207,240))
                    end
                end
            end
            if matched==0 then
                showEmpty(query~="" and "No differences match this filter." or "No path/count or source-coverage differences in visible inventory.")
            end
            footer.Text=string.format("%d/%d shown | +%d instances | -%d instances | %d coverage differences%s",
                shown,matched,result.addedInstances,result.removedInstances,#result.coverageChanged,
                result.differentPlace and " | Different place!" or "")
        end
    else
        local selected={}
        for _,record in pairs(records) do
            local visible=filterMode=="All"
                or (filterMode=="Remotes" and record.kind=="remote")
                or (filterMode=="Findings" and #record.findings>0)
                or (filterMode=="Scripts" and record.kind=="script")
                or (filterMode=="Unassessed" and record.kind=="script" and record.sourceStatus~="readable" and record.sourceStatus~="truncated")
            if visible then
                local keep=query==""
                if not keep then
                    local words={record.path,record.class,record.sourceStatus or ""}
                    for _,finding in ipairs(record.findings) do
                        words[#words+1]=finding.id
                        words[#words+1]=finding.severity
                    end
                    keep=string.find(string.lower(table.concat(words," ")),query,1,true)~=nil
                end
                if keep then selected[#selected+1]=record end
            end
        end
        table.sort(selected,function(a,b)
            if #a.findings~=#b.findings then return #a.findings>#b.findings end
            if a.path~=b.path then return a.path<b.path end
            return a.class<b.class
        end)
        matched=#selected
        for i=1,math.min(LIMIT,matched) do
            local record=selected[i]
            local detail=displaySource(record.sourceStatus or "unknown")
            if record.kind=="remote" then
                detail=record.class.." | Visible endpoint; server handler not assessed."
            else
                detail=detail..string.format(" | Returned %d bytes | Analyzed %d bytes | %d matches",record.sourceBytes or 0,record.analyzedBytes or 0,#record.findings)
            end
            if #record.findings>0 then
                local f=record.findings[1]
                detail=string.format("%s | %s | line %d | %s (+%d more)",string.upper(f.severity),f.id,f.line or 0,f.reason,#record.findings-1)
            end
            local uncertain=record.kind=="script" and record.sourceStatus~="readable"
            local tone = nil
            for _,f in ipairs(record.findings) do
                if f.severity == "critical" then tone = Color3.fromRGB(255,120,120); break end
            end
            if not tone and uncertain then tone = Color3.fromRGB(236,196,131) end
            addRow(i,record.class.." | "..record.name,record.path,detail,tone)
            shown=i
        end
        if matched==0 then
            local emptyMessage="No matching items for this filter."
            if filterMode=="Findings" and stats.signals==0 then
                emptyMessage=stats.readable==0
                    and "No source with visible code was available. Backdoor status: UNKNOWN."
                    or "No lexical matches in the assessed source."
            end
            showEmpty(emptyMessage)
        end
        footer.Text=string.format("%d/%d shown | Paths at last inspection.",shown,matched)
    end
end

local refreshPending=false
local function scheduleRender()
    if refreshPending or closed or busy then return end
    refreshPending=true
    task.delay(0.8,function()
        refreshPending=false
        render(false)
    end)
end

local function inspectSafe(obj)
    local ok,result=pcall(inspect,obj)
    if ok then
        if result or records[obj] then
            records[obj]=result
            statsDirty=true
            inventoryRevision+=1
        end
        return result
    end
    stats.errors+=1
    return nil
end

local function disconnectAll()
    for _, connection in ipairs(connections) do connection:Disconnect() end
    table.clear(connections)
    running=false
end
local function noteChange(action,obj,prior,record)
    if busy or closed then return nil end
    local observedPath,pathBasis
    if obj:IsDescendantOf(game) then
        observedPath=pathOf(obj)
        pathBasis="at_event"
    elseif record and record.path then
        observedPath=record.path
        pathBasis="last_inspection"
    elseif type(prior)=="table" and prior.path then
        observedPath=prior.path
        pathBasis="at_addition"
    else
        pathBasis="unavailable"
    end
    local entry={event=action,secondsSinceWatch=roundMs(math.max(0,os.clock()-watchStarted)),
        class=obj.ClassName,name=obj.Name,path=observedPath,pathBasis=pathBasis,
        pathUnavailable=observedPath==nil,sourceStatus=record and record.sourceStatus or nil}
    return observe(behavior,entry,prior)
end

local function watch()
    if running or closed then return end
    running=true
    table.insert(connections,game.DescendantAdded:Connect(function(obj)
        if closed or excluded(obj) or not obj:IsDescendantOf(game) then return end
        if knownObjects[obj] then return end
        stats.objects+=1
        local record=inspectSafe(obj)
        knownObjects[obj]=noteChange("added",obj,nil,record) or true
        scheduleRender()
    end))
    table.insert(connections,game.DescendantRemoving:Connect(function(obj)
        if closed or excluded(obj) then return end
        local prior=knownObjects[obj]
        if not prior then return end
        noteChange("removed",obj,prior,records[obj])
        knownObjects[obj]=nil
        stats.objects=math.max(0,stats.objects-1)
        if records[obj] then
            records[obj]=nil
            statsDirty=true
            inventoryRevision+=1
        end
        scheduleRender()
    end))
end

local function addSignatureFinding(f)
    local key = "__sig_" .. f.id .. "_" .. (f.path or "unknown")
    if records[key] then return end
    records[key] = {
        name = f.id, path = f.path or "<unknown>", class = "SIGNATURE",
        kind = "script", sourceStatus = "readable",
        sourceBytes = 0, analyzedBytes = 0,
        findings = {{id = f.id, severity = f.severity, line = 0, reason = f.reason}},
        isSignature = true,
    }
    statsDirty = true
    inventoryRevision += 1
end

local function scan()
    if busy or closed then return end
    busy=true
    disconnectAll()
    records={}
    knownObjects={}
    statsDirty=true
    inventoryRevision+=1
    lastRenderedKey=nil
    stats.objects,stats.errors=0,0
    watch()
    local ok, descendants=pcall(function() return game:GetDescendants() end)
    if not ok then
        busy=false
        disconnectAll()
        warn("[BloxSentinel] Unable to enumerate descendants")
        return
    end
    for i,obj in ipairs(descendants) do
        if closed then busy=false; return end
        if not excluded(obj) and obj:IsDescendantOf(game) then
            if not knownObjects[obj] then
                knownObjects[obj]=true
                stats.objects += 1
            end
            inspectSafe(obj)
        end
        if i%300==0 then
            if status then status.Text="Scanning "..i.." / "..#descendants end
            task.wait()
        end
    end

    if status then status.Text = "Running signature checks..." end
    local okSig, sigFindings = pcall(checkBackdoorSignatures)
    if okSig and sigFindings then
        for _, f in ipairs(sigFindings) do
            addSignatureFinding(f)
        end
    end

    busy=false
    behavior=newBehavior()
    watchStarted=os.clock()
    watch()
    render(true)
end

local function runProbe()
    if probing or closed or busy then return end
    probing = true
    disconnectAll()
    if status then status.Text = "Starting behavioral probe..." end
    task.spawn(function()
        local ok, findings, diag = pcall(probeRemotes)
        probing = false
        if ok and findings then
            local added = 0
            for _, f in ipairs(findings) do
                local key = "__probe_" .. (f.path or "unknown")
                if not records[key] then
                    records[key] = {
                        name = "BACKDOOR", path = f.path or "<unknown>", class = "BACKDOOR",
                        kind = "backdoor", sourceStatus = "readable",
                        sourceBytes = 0, analyzedBytes = 0,
                        findings = {{id = f.id, severity = f.severity, line = 0, reason = f.reason}},
                        note = f.reason,
                        isProbe = true,
                    }
                    statsDirty = true
                    stats.backdoors += 1
                    inventoryRevision += 1
                    added += 1
                end
            end
            local diagText = ""
            if diag then
                diagText = string.format(
                    " | Probed: %d remotes, %d payloads sent, %d markers tracked, %d seen, %d confirmed",
                    diag.totalRemotes, diag.sentPayloads, diag.markersTracked, diag.markersSeenCount, diag.markersFound
                )
            end
            if status then
                status.Text = string.format("Probe tamamlandi. %d backdoor bulundu.%s", added, diagText)
            end
            if added > 0 then
                filterMode = "Backdoors"
            end
        else
            if status then status.Text = "Probe sirasinda hata: " .. tostring(findings) end
        end
        watch()
        render(true)
    end)
end

function Sentinel.Report()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    if probing then return nil,"Probe in progress" end
    refreshRecords()
    local ok,result=pcall(makeReport)
    if not ok then return nil,tostring(result) end
    lastReport=result
    return result
end
function Sentinel.CaptureBaseline()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    refreshRecords()
    local map=snapshot()
    local paths,instances=0,0
    for _,row in pairs(map) do
        paths+=1
        instances+=row.count
    end
    if paths>BASELINE_MAX_ROWS then return nil,"Too many paths for a reference." end
    baseline=map
    baselineMeta={capturedAtUTC=os.date("!%Y-%m-%dT%H:%M:%SZ"),placeId=game.PlaceId,gameId=game.GameId,rows=paths,instances=instances}
    baselineRevision+=1
    return true
end
function Sentinel.ExportBaseline()
    if closed then return nil,"Scanner closed" end
    if not baseline then return nil,"Capture or import a reference first." end
    local ok,value=pcall(function()
        return HttpService:JSONEncode({format=BASELINE_FORMAT,version=VERSION,
            placeId=baselineMeta.placeId,gameId=baselineMeta.gameId,capturedAtUTC=baselineMeta.capturedAtUTC,rows=sortedSnapshot(baseline)})
    end)
    if not ok or type(value)~="string" then return nil,"Reference export failed." end
    if #value>BASELINE_MAX_BYTES then return nil,"Reference JSON is too large to export." end
    return value
end
function Sentinel.ImportBaseline(raw)
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    if type(raw)~="string" or #raw==0 or #raw>BASELINE_MAX_BYTES then return nil,"Reference JSON is empty or too large." end
    local ok,value=pcall(function() return HttpService:JSONDecode(raw) end)
    if not ok then return nil,"Reference JSON could not be decoded." end
    local map,meta=validateReference(value)
    if not map then return nil,meta end
    baseline=map
    baselineMeta=meta
    baselineRevision+=1
    return true
end
function Sentinel.ClearBaseline()
    baseline=nil
    baselineMeta=nil
    baselineRevision+=1
end
function Sentinel.Rescan() task.spawn(scan) end
function Sentinel.RunProbe() runProbe() end
function Sentinel.Close()
    closed=true
    disconnectAll()
    if gui then gui:Destroy() end
    table.clear(records)
    table.clear(knownObjects)
    behavior=newBehavior()
    Sentinel.ClearBaseline()
end
function Sentinel.Diagnostics()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    recount()
    return HttpService:JSONEncode({
        version=VERSION,counts=table.clone(stats),ruleTest=ruleTest,behaviorTest=behaviorTest,serverCoverage="unavailable",
        observations=observationRows(behavior,40),
        baselineSummary=referenceSummary(compareSnapshot()),referenceTest=referenceTest,
        probeDiagnostics=probeDiagnostics,
        probeResults=(function()
            local r = {}
            for remote in pairs(probeResults) do table.insert(r, pathOf(remote)) end
            return r
        end)(),
        objectChanges={counts=table.clone(behavior.counts),recent=table.clone(behavior.recent),limit=behavior.recentLimit}
    })
end
function Sentinel.GetLastReport() return lastReport end

local playerGui=player:WaitForChild("PlayerGui",10)
if playerGui then
    gui=create("ScreenGui",playerGui,{Name="BloxSentinelClient",ResetOnSpawn=false,DisplayOrder=100,IgnoreGuiInset=false})
    local panel=create("Frame",gui,{AnchorPoint=Vector2.new(0.5,0.5),Position=UDim2.fromScale(0.5,0.5),Size=UDim2.fromScale(0.90,0.88),BackgroundColor3=Color3.fromRGB(14,21,34)})
    corner(panel,12)
    create("UISizeConstraint",panel,{MaxSize=Vector2.new(920,740)})
    label(panel,{Text="BloxSentinel / CLIENT v"..VERSION,Position=UDim2.fromOffset(16,12),Size=UDim2.new(1,-32,0,26),TextSize=20,Font=Enum.Font.GothamBold})
    label(panel,{Text="Lifecycle | Signatures | Behavioral probe (own/authorized games only)",Position=UDim2.fromOffset(16,40),Size=UDim2.new(1,-32,0,20),TextSize=12,TextColor3=Color3.fromRGB(150,167,192),TextTruncate=Enum.TextTruncate.AtEnd})
    local controls=create("Frame",panel,{Position=UDim2.fromOffset(16,67),Size=UDim2.new(1,-32,0,34),BackgroundTransparency=1})
    local rescan=button(controls,"Rescan",0,0.18)
    local probeBtn=button(controls,"Probe",0.18,0.18)
    local capture=button(controls,"Baseline",0.36,0.18)
    local export=button(controls,"JSON",0.54,0.15)
    local diagnostics=button(controls,"Stats",0.69,0.15)
    local close=button(controls,"Close",0.84,0.16)

    local tabs=create("Frame",panel,{Position=UDim2.fromOffset(16,110),Size=UDim2.new(1,-32,0,30),BackgroundTransparency=1})
    local tabButtons={}
    local widths={0.15,0.11,0.12,0.10,0.10,0.14,0.08,0.20}
    local offset=0
    for i,name in ipairs(filters) do
        local mode=name
        local tab=button(tabs,name,offset,widths[i])
        tab.TextSize=11
        tabButtons[name]=tab
        if mode==filterMode then tab.BackgroundColor3=Color3.fromRGB(22,111,121) end
        tab.Activated:Connect(function()
            filterMode=mode
            if mode=="Diff" and not busy then refreshRecords() end
            for key,value in pairs(tabButtons) do
                value.BackgroundColor3=key==mode and Color3.fromRGB(22,111,121) or Color3.fromRGB(39,55,77)
            end
            if list then list.CanvasPosition=Vector2.new(0,0) end
            render(true)
        end)
        offset+=widths[i]
    end
    search=create("TextBox",panel,{Position=UDim2.fromOffset(16,149),Size=UDim2.new(1,-32,0,30),PlaceholderText="Search path, name, class, category or rule...",Text="",ClearTextOnFocus=false,BackgroundColor3=Color3.fromRGB(29,41,59),TextColor3=Color3.fromRGB(235,242,255),PlaceholderColor3=Color3.fromRGB(156,170,191),Font=Enum.Font.Gotham,TextSize=13})
    corner(search,6)
    status=label(panel,{Text="Preparing scan...",Position=UDim2.fromOffset(16,185),Size=UDim2.new(1,-32,0,66),TextSize=11,TextWrapped=true,TextColor3=Color3.fromRGB(151,199,240)})
    footer=label(panel,{Text="Waiting for scan.",Position=UDim2.new(0,16,1,-33),Size=UDim2.new(1,-32,0,26),TextSize=10,TextColor3=Color3.fromRGB(150,167,192),TextWrapped=true})
    list=create("ScrollingFrame",panel,{Position=UDim2.fromOffset(16,255),Size=UDim2.new(1,-32,1,-294),BackgroundTransparency=1,BorderSizePixel=0,CanvasSize=UDim2.fromOffset(0,0),AutomaticCanvasSize=Enum.AutomaticSize.Y,ScrollBarThickness=5})
    create("UIListLayout",list,{Padding=UDim.new(0,6),SortOrder=Enum.SortOrder.LayoutOrder})

    rescan.Activated:Connect(Sentinel.Rescan)
    probeBtn.Activated:Connect(function()
        if probing then
            status.Text = "Probe already running..."
            return
        end
        local confirmGui = create("ScreenGui", playerGui, {Name="ConfirmProbe", ResetOnSpawn=false, DisplayOrder=200})
        local cframe = create("Frame", confirmGui, {AnchorPoint=Vector2.new(0.5,0.5), Position=UDim2.fromScale(0.5,0.5), Size=UDim2.fromOffset(400,180), BackgroundColor3=Color3.fromRGB(20,31,46)})
        corner(cframe, 10)
        label(cframe, {Text="Behavioral Probe", Position=UDim2.fromOffset(16,12), Size=UDim2.new(1,-32,0,26), Font=Enum.Font.GothamBold, TextSize=16})
        label(cframe, {Text="This will FIRE every remote in the game with a test payload. Only run on your own or authorized games.", Position=UDim2.fromOffset(16,42), Size=UDim2.new(1,-32,0,60), TextWrapped=true, TextSize=12, TextColor3=Color3.fromRGB(236,196,131)})
        local yesBtn = button(cframe, "Run Probe", 0.05, 0.4)
        yesBtn.Position = UDim2.new(0.05, 0, 1, -50)
        yesBtn.Size = UDim2.new(0.4, -10, 0, 36)
        local noBtn = button(cframe, "Cancel", 0.55, 0.4)
        noBtn.Position = UDim2.new(0.55, 0, 1, -50)
        noBtn.Size = UDim2.new(0.4, -10, 0, 36)
        yesBtn.Activated:Connect(function() confirmGui:Destroy() runProbe() end)
        noBtn.Activated:Connect(function() confirmGui:Destroy() end)
    end)
    search:GetPropertyChangedSignal("Text"):Connect(scheduleRender)
    close.Activated:Connect(Sentinel.Close)

    local referencePanel=create("Frame",panel,{Name="ReferencePanel",AnchorPoint=Vector2.new(0.5,0.5),
        Position=UDim2.fromScale(0.5,0.5),Size=UDim2.fromScale(0.94,0.88),ZIndex=30,
        BackgroundColor3=Color3.fromRGB(20,31,46),ClipsDescendants=true,Visible=false})
    corner(referencePanel,10)
    label(referencePanel,{Text="Reference inventory",Position=UDim2.fromOffset(14,10),
        Size=UDim2.new(1,-28,0,25),Font=Enum.Font.GothamBold,TextSize=17,ZIndex=31})
    label(referencePanel,{Text="Capture a reference, copy it for another session, or paste a saved JSON below.",
        Position=UDim2.fromOffset(14,39),Size=UDim2.new(1,-28,0,48),TextWrapped=true,ZIndex=31,TextSize=12})
    local referenceLabel=label(referencePanel,{Text="No reference",Position=UDim2.fromOffset(14,92),
        Size=UDim2.new(1,-28,0,33),TextWrapped=true,ZIndex=31,TextSize=12,TextColor3=Color3.fromRGB(158,209,238)})
    local input=create("TextBox",referencePanel,{Position=UDim2.fromOffset(14,132),Size=UDim2.new(1,-28,1,-220),
        BackgroundColor3=Color3.fromRGB(10,18,30),TextColor3=Color3.fromRGB(226,237,246),TextSize=11,Font=Enum.Font.Code,
        Text="",PlaceholderText="Paste reference JSON here",ClearTextOnFocus=false,MultiLine=true,TextWrapped=false,
        TextXAlignment=Enum.TextXAlignment.Left,TextYAlignment=Enum.TextYAlignment.Top,ZIndex=31})
    corner(input,6)
    local referenceControls=create("Frame",referencePanel,{Position=UDim2.new(0,14,1,-80),Size=UDim2.new(1,-28,0,36),
        BackgroundTransparency=1,ZIndex=31})
    local take=button(referenceControls,"Capture",0,0.22)
    local copy=button(referenceControls,"Copy",0.22,0.18)
    local import=button(referenceControls,"Import",0.40,0.22)
    local clear=button(referenceControls,"Clear",0.62,0.18)
    local finish=button(referenceControls,"Close",0.80,0.20)
    for _,b in ipairs({take,copy,import,clear,finish}) do b.ZIndex=32 end
    local function describeReference(message)
        local info=baselineMeta and string.format("%d paths / %d instances | %s",baselineMeta.rows,baselineMeta.instances,baselineMeta.capturedAtUTC) or "No reference captured."
        if baselineMeta and (baselineMeta.placeId~=game.PlaceId or baselineMeta.gameId~=game.GameId) then
            info=info.." | Different place"
        end
        referenceLabel.Text=message and (message.." | "..info) or info
    end
    capture.Activated:Connect(function() referencePanel.Visible=true describeReference() end)
    take.Activated:Connect(function()
        local ok,err=Sentinel.CaptureBaseline()
        describeReference(ok and "Reference captured." or err)
    end)
    copy.Activated:Connect(function()
        local data,err=Sentinel.ExportBaseline()
        if not data then describeReference(err);return end
        if type(setclipboard)=="function" and pcall(setclipboard,data) then
            describeReference("Reference copied.")
        else
            input.Text=data
            describeReference("Reference in text box; select and copy it.")
        end
    end)
    import.Activated:Connect(function()
        local ok,err=Sentinel.ImportBaseline(input.Text)
        if ok then input.Text="" end
        describeReference(ok and "Reference imported." or err)
    end)
    clear.Activated:Connect(function()
        Sentinel.ClearBaseline()
        input.Text=""
        describeReference("Reference cleared.")
    end)
    finish.Activated:Connect(function() referencePanel.Visible=false render(true) end)
    diagnostics.Activated:Connect(function()
        local report,err=Sentinel.Diagnostics()
        if not report then status.Text=err; return end
        local copied=false
        if type(setclipboard)=="function" then copied=pcall(setclipboard,report) end
        if copied then status.Text="Stats copied." else print("[BloxSentinel diagnostics] "..report) status.Text="Compact diagnostics printed to output." end
    end)
    export.Activated:Connect(function()
        local report,err=Sentinel.Report()
        if not report then status.Text=err; return end
        local clip=setclipboard
        local copied=false
        if type(clip)=="function" then copied=pcall(clip,report) end
        if copied then status.Text="JSON report copied." else print("[BloxSentinel JSON] "..report) status.Text="JSON report printed to output." end
    end)
else
    warn("[BloxSentinel] PlayerGui unavailable. Use returned API for reports.")
end
Sentinel.Rescan()
return Sentinel
