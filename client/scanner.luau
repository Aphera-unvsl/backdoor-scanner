-- BloxSentinel Client v0.5.0 | Client-side, read-only inventory and lifecycle observations.
-- Run on experiences you own or are authorized to audit. No remote invocations.
local Sentinel = {}
local Players = game:GetService("Players")
local HttpService = game:GetService("HttpService")
local player = Players.LocalPlayer
assert(player, "BloxSentinel Client must run in a Roblox client context")
local VERSION = "0.5.0"
local LIMIT = 250
local MAX_SOURCE = 256000
local running, busy, closed = false, false, false
local records, connections, knownObjects = {}, {}, {}
local stats = {objects=0, remotes=0, scripts=0, readable=0, skipped=0, empty=0, noTokens=0, truncated=0, sourceBytes=0, analyzedBytes=0, errors=0, signals=0}
local lastReport = ""
local watchStarted=os.clock()
local baseline = nil
local baselineTime = nil
local gui,list,status,search,footer
local filterMode="Observations"
local filters={"Observations","Findings","Remotes","Scripts","Unassessed","All"}
local statsDirty=true
local inventoryRevision=0
local lastRenderedKey=nil
local rules = {
    {id="DYNAMIC_CODE", pattern="loadstring%s*%(", severity="review", description="Dynamic code evaluation; inspect origin and authorization."},
    {id="ASSET_REQUIRE", pattern="require%s*%(%s*%d+", severity="review", description="External asset module dependency; verify ownership and contents."},
    {id="HTTP_REQUEST", pattern=":%s*getasync%s*%(", severity="info", description="HTTP read; verify endpoint and usage."},
    {id="HTTP_REQUEST", pattern=":%s*requestasync%s*%(", severity="info", description="HTTP request; verify endpoint and usage."},
    {id="HTTP_POST", pattern=":%s*postasync%s*%(", severity="info", description="HTTP submission; verify destination and data."},
    {id="ENCODING", pattern="string%s*%.%s*char%s*%(", severity="info", description="Character construction; may be normal encoding or obfuscation."},
    {id="ENVIRONMENT_ACCESS", pattern="getfenv%s*%(", severity="info", description="Dynamic environment access; review its purpose."},
    {id="ENVIRONMENT_CHANGE", pattern="setfenv%s*%(", severity="review", description="Dynamic environment modification; review its purpose."},
    {id="ASSET_INSERTION", pattern=":%s*loadasset%s*%(", severity="review", description="Dynamic asset loading; review asset origin."},
    {id="SHARED_STATE", pattern="_g%s*%[", severity="info", description="Global table access; review shared state dependencies."},
    {id="HTTP_JSON_DECODE", pattern=":%s*jsondecode%s*%(", severity="info", description="External or serialized data parsing; inspect trust boundaries if relevant."},
    {id="SERVER_HANDLER", pattern="%.onserverevent%s*:%s*connect%s*%(", severity="review", description="Server event handler reference; developer should verify server-side validation."},
    {id="SERVER_CALLBACK", pattern="%.onserverinvoke%s*=", severity="review", description="Server callback reference; developer should verify server-side validation."},
}

-- Observation engine, operating only on already-observed instance lifecycle data.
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
        -- Display priority only. This does not estimate maliciousness.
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

-- Only synthetic event data. These tests never create or touch game objects.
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
    -- Empty source properties and comment/string-only placeholders provide no code evidence.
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

-- Test strings only: never evaluate or run these fixtures.
local function checkRules()
    local cases={
        {source="  \t\n ",expected=0,status="empty"},
        {source="-- loadstring(fake)\n-- require(123456)",expected=0,status="no_tokens"},
        {source="local text = 'loadstring(fake)'",expected=0,status="readable"},
        {source="local answer = 42",expected=0,status="readable"},
        {source="local x = loadstring\n (value)",expected=1,status="readable",id="DYNAMIC_CODE"},
        {source="local x = require(123456)",expected=1,status="readable",id="ASSET_REQUIRE"},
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

local function excluded(obj)
    return gui and (obj == gui or obj:IsDescendantOf(gui))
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
    stats.remotes,stats.scripts,stats.readable,stats.skipped,stats.truncated=0,0,0,0,0
    stats.empty,stats.noTokens,stats.sourceBytes,stats.analyzedBytes=0,0,0,0
    for _, record in pairs(records) do
        stats.signals+=#record.findings
        if record.kind == "remote" then
            stats.remotes += 1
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

local function orderedRecords()
    local result = {}
    for _, record in pairs(records) do table.insert(result, record) end
    table.sort(result, function(a,b)
        local function priority(record)
            for _, finding in ipairs(record.findings) do
                if finding.severity == "review" then return 2 end
            end
            return #record.findings > 0 and 1 or 0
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
    if changed then
        statsDirty=true
        inventoryRevision+=1
    end
end

local function snapshot()
    local result={}
    for _,record in pairs(records) do
        local key=record.class .. "\0" .. record.path
        local row=result[key]
        if row then
            row.count += 1
        else
            result[key]={class=record.class, path=record.path, kind=record.kind, count=1}
        end
    end
    return result
end

local function compareSnapshot()
    if not baseline then return nil end
    local current=snapshot()
    local added,removed={},{}
    for key,row in pairs(current) do
        local delta=row.count-(baseline[key] and baseline[key].count or 0)
        if delta>0 then table.insert(added,{class=row.class,path=row.path,kind=row.kind,count=delta}) end
    end
    for key,row in pairs(baseline) do
        local delta=row.count-(current[key] and current[key].count or 0)
        if delta>0 then table.insert(removed,{class=row.class,path=row.path,kind=row.kind,count=delta}) end
    end
    local function sortRows(a,b)
        if a.path ~= b.path then return a.path < b.path end
        return a.class < b.class
    end
    table.sort(added,sortRows)
    table.sort(removed,sortRows)
    return {
        capturedAtUTC=baselineTime,
        added=added,removed=removed,
        note="Path and class comparison of client-visible remotes and scripts. Renames or replication changes may appear as removal/addition. No causal attribution."
    }
end

local function makeReport()
    recount()
    local report = {
        tool="BloxSentinel Client", version=VERSION,
        timestampUTC=os.date("!%Y-%m-%dT%H:%M:%SZ"),
        placeId=game.PlaceId, gameId=game.GameId,
        scope="client-visible instances only",
        confirmation="UNKNOWN: server source is not assessed by this tool.",
        findingInterpretation=stats.readable==0 and "No source was readable; zero findings is unassessed." or "Only accessible source was analyzed; lexical signals need developer verification.",
        limitations={"Server-only descendants and handlers are not accessible.", "Source checks are lexical heuristics, not a full parser; false positives and negatives are possible.", "Names and paths may be duplicated; current paths are recorded at inspection.", "No remotes were invoked."},
        counts=table.clone(stats), inventory=orderedRecords(),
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
        baselineComparison=compareSnapshot(),
        behaviorTest=behaviorTest,
        observations=observationRows(behavior),
        objectChanges={counts=table.clone(behavior.counts),recent=table.clone(behavior.recent),limit=behavior.recentLimit},
        observationLimitations="Client-visible changes after the most recent completed scan. Paths can repeat across instances. Paired lifetimes use the same in-session instance reference. Streaming or replication may appear as added/removed events. No execution, source ownership or causation is inferred."
    }
    return HttpService:JSONEncode(report)
end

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
    local cover=string.format("Source: %d assessed | %d empty | %d no tokens | %d denied | %d bytes",
        stats.readable,stats.empty,stats.noTokens,stats.skipped,stats.analyzedBytes)
    local detail=string.format("Code matches: %d | Observations: +%d / -%d | Source tests %d/%d | Behavior tests %d/%d | Errors: %d",
        stats.signals,behavior.counts.added,behavior.counts.removed,ruleTest.passed,ruleTest.total,
        behaviorTest.passed,behaviorTest.total,stats.errors)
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
            if ok then status.Text="Path copied. The path is a client observation, not an object identity.";return end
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
    local key=filterMode.."\0"..query.."\0"..tostring(revision)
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
                "Waiting for client-visible changes after the scan. Appearing or disappearing objects may reflect replication, streaming or normal gameplay.")
        end
        footer.Text=string.format("%d/%d shown | %d repeating paths | %d script groups | %d remote groups | %d ungrouped events",
            shown,matched,summary.repeatedGroups,summary.scriptGroups,summary.remoteGroups,summary.ungroupedEvents)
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
                    local words={record.path,record.class,record.sourceStatus}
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
            local detail=displaySource(record.sourceStatus)
            if record.kind=="remote" then detail="Remote inventory only. Server handler not visible." end
            if #record.findings>0 then
                local f=record.findings[1]
                detail=string.format("%s | %s | line %d | %s (+%d more)",string.upper(f.severity),f.id,f.line,f.reason,#record.findings-1)
            end
            local uncertain=record.kind=="script" and record.sourceStatus~="readable"
            addRow(i,record.class.." | "..record.name,record.path,detail,uncertain and Color3.fromRGB(236,196,131) or nil)
            shown=i
        end
        if matched==0 then
            local emptyMessage="No matching items for this filter."
            if filterMode=="Findings" and stats.signals==0 then
                emptyMessage=stats.readable==0
                    and "No source with visible code was available. Backdoor status: UNKNOWN. Use Observations for client-visible activity or Unassessed for source coverage."
                    or "No lexical matches in the assessed source. Server code remains unavailable; this does not establish safety."
            end
            showEmpty(emptyMessage)
        end
        footer.Text=string.format("%d/%d shown | Paths at last inspection; export refreshes visible paths. Server coverage unavailable.",shown,matched)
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
-- Observable membership changes only. Does not invoke or intercept any remote.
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
    busy=false
    behavior=newBehavior()
    watchStarted=os.clock()
    watch()
    render(true)
end

function Sentinel.Report()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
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
    baseline=snapshot()
    baselineTime=os.date("!%Y-%m-%dT%H:%M:%SZ")
    return true
end
function Sentinel.Rescan()
    task.spawn(scan)
end
function Sentinel.Close()
    closed=true
    disconnectAll()
    if gui then gui:Destroy() end
    table.clear(records)
    table.clear(knownObjects)
    behavior=newBehavior()
    baseline=nil
    baselineTime=nil
end
function Sentinel.Diagnostics()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    recount()
    return HttpService:JSONEncode({
        version=VERSION,counts=table.clone(stats),ruleTest=ruleTest,behaviorTest=behaviorTest,serverCoverage="unavailable",
        observations=observationRows(behavior,40),
        objectChanges={counts=table.clone(behavior.counts),recent=table.clone(behavior.recent),limit=behavior.recentLimit,
            explanation="Client-observed membership changes since last scan. Normal gameplay, streaming and replication may cause changes. Removed paths may reflect the last observed path."}
    })
end

function Sentinel.GetLastReport()
    return lastReport
end

local playerGui=player:WaitForChild("PlayerGui",10)
if playerGui then
    gui=create("ScreenGui",playerGui,{Name="BloxSentinelClient",ResetOnSpawn=false,DisplayOrder=100,IgnoreGuiInset=false})
    local panel=create("Frame",gui,{AnchorPoint=Vector2.new(0.5,0.5),Position=UDim2.fromScale(0.5,0.5),Size=UDim2.fromScale(0.90,0.88),BackgroundColor3=Color3.fromRGB(14,21,34)})
    corner(panel,12)
    create("UISizeConstraint",panel,{MaxSize=Vector2.new(900,720)})
    label(panel,{Text="BloxSentinel / CLIENT v0.5.0",Position=UDim2.fromOffset(16,12),Size=UDim2.new(1,-32,0,26),TextSize=20,Font=Enum.Font.GothamBold})
    label(panel,{Text="Lifecycle observations | Source signals | Server coverage unavailable",Position=UDim2.fromOffset(16,40),Size=UDim2.new(1,-32,0,20),TextSize=12,TextColor3=Color3.fromRGB(150,167,192),TextTruncate=Enum.TextTruncate.AtEnd})
    local controls=create("Frame",panel,{Position=UDim2.fromOffset(16,67),Size=UDim2.new(1,-32,0,34),BackgroundTransparency=1})
    local rescan=button(controls,"Rescan",0,0.22)
    local capture=button(controls,"Baseline",0.22,0.22)
    local export=button(controls,"JSON",0.44,0.18)
    local diagnostics=button(controls,"Stats",0.62,0.20)
    local close=button(controls,"Close",0.82,0.18)
    local tabs=create("Frame",panel,{Position=UDim2.fromOffset(16,110),Size=UDim2.new(1,-32,0,30),BackgroundTransparency=1})
    local tabButtons={}
    local widths={0.22,0.17,0.16,0.15,0.19,0.11}
    local offset=0
    for i,name in ipairs(filters) do
        local mode=name
        local tab=button(tabs,name,offset,widths[i])
        tab.TextSize=11
        tabButtons[name]=tab
        if mode==filterMode then tab.BackgroundColor3=Color3.fromRGB(22,111,121) end
        tab.Activated:Connect(function()
            filterMode=mode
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
    search:GetPropertyChangedSignal("Text"):Connect(scheduleRender)

    close.Activated:Connect(Sentinel.Close)
    capture.Activated:Connect(function()
        local ok,err=Sentinel.CaptureBaseline()
        status.Text=ok and "Baseline saved in memory. Rescan, then export JSON to compare." or err
    end)
    diagnostics.Activated:Connect(function()
        local report,err=Sentinel.Diagnostics()
        if not report then status.Text=err; return end
        local copied=false
        if type(setclipboard)=="function" then copied=pcall(setclipboard,report) end
        if copied then
            status.Text="Stats copied. Switch tabs to restore counters. Rescan clears observations."
        else
            print("[BloxSentinel diagnostics] "..report)
            status.Text="Compact diagnostics printed to output."
        end
    end)
    export.Activated:Connect(function()
        local report,err=Sentinel.Report()
        if not report then status.Text=err; return end
        -- Optional clipboard support; no filesystem or network writes.
        local clip=setclipboard
        local copied=false
        if type(clip)=="function" then copied=pcall(clip,report) end
        if copied then
            status.Text="JSON report copied."
        else
            print("[BloxSentinel JSON] "..report)
            status.Text="JSON report printed to output."
        end
    end)
else
    warn("[BloxSentinel] PlayerGui unavailable. Use returned API for reports.")
end
Sentinel.Rescan()
return Sentinel
