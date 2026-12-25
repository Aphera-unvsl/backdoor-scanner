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
        timestampUTC=os.date("!%Y
