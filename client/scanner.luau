-- BloxSentinel Client v0.4.1 | Client-side, read-only security inventory.
-- Run on experiences you own or are authorized to audit. No remote invocations.
local Sentinel = {}
local Players = game:GetService("Players")
local HttpService = game:GetService("HttpService")
local player = Players.LocalPlayer
assert(player, "BloxSentinel Client must run in a Roblox client context")
local VERSION = "0.4.1"
local LIMIT = 500
local MAX_SOURCE = 256000
local running, busy, closed = false, false, false
local records, connections, knownObjects = {}, {}, {}
local stats = {objects=0, remotes=0, scripts=0, readable=0, skipped=0, empty=0, noTokens=0, truncated=0, sourceBytes=0, analyzedBytes=0, errors=0}
local lastReport = ""
local changes={}
local changeCounts={added=0,removed=0}
local CHANGE_LIMIT=40
local watchStarted=os.clock()
local baseline = nil
local baselineTime = nil
local gui, list, status, search, filterButton
local filterMode = 2
local filters = {"Findings", "Remotes", "Scripts", "Unassessed", "All"}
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
    stats.remotes,stats.scripts,stats.readable,stats.skipped,stats.truncated=0,0,0,0,0
    stats.empty,stats.noTokens,stats.sourceBytes,stats.analyzedBytes=0,0,0,0
    for _, record in pairs(records) do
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
    for obj,record in pairs(records) do
        if obj:IsDescendantOf(game) then
            record.name=obj.Name
            record.path=pathOf(obj)
        else
            records[obj]=nil
        end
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
        baselineComparison=compareSnapshot()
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

local function render()
    if closed or not list then return end
    refreshRecords()
    recount()
    for _, child in ipairs(list:GetChildren()) do
        if child:IsA("Frame") then child:Destroy() end
    end
    local query = string.lower(search.Text)
    local shown, matched = 0,0
    local findings = 0
    for _,record in pairs(records) do findings+=#record.findings end
    local selected={}
    for _,record in pairs(records) do
        local visible=filterMode==5
            or (filterMode==2 and record.kind=="remote")
            or (filterMode==1 and #record.findings>0)
            or (filterMode==3 and record.kind=="script")
            or (filterMode==4 and record.kind=="script" and record.sourceStatus~="readable" and record.sourceStatus~="truncated")
        local words={record.path,record.class,record.sourceStatus}
        for _,finding in ipairs(record.findings) do
            table.insert(words,finding.id)
            table.insert(words,finding.severity)
        end
        local hay=string.lower(table.concat(words," "))
        if visible and (query=="" or string.find(hay,query,1,true)) then
            table.insert(selected,record)
        end
    end
    table.sort(selected,function(a,b)
        if #a.findings~=#b.findings then return #a.findings>#b.findings end
        if a.path~=b.path then return a.path<b.path end
        return a.class<b.class
    end)
    matched=#selected
    for _,record in ipairs(selected) do
        if shown < LIMIT then
                shown += 1
                local row=create("Frame",list,{LayoutOrder=shown,Size=UDim2.new(1,-9,0,76),BackgroundColor3=Color3.fromRGB(24,34,49)})
                corner(row,7)
                local title=record.class.."  |  "..record.name
                label(row,{Text=title,Position=UDim2.fromOffset(10,7),Size=UDim2.new(1,-20,0,17),TextTruncate=Enum.TextTruncate.AtEnd,Font=Enum.Font.GothamSemibold})
                label(row,{Text=record.path,Position=UDim2.fromOffset(10,26),Size=UDim2.new(1,-20,0,16),TextColor3=Color3.fromRGB(147,181,219),TextTruncate=Enum.TextTruncate.AtEnd,TextSize=11})
                local detail=record.note or record.sourceStatus
                if #record.findings>0 then
                    local f=record.findings[1]
                    detail=string.format("%s | %s | line %d | %s (+%d more)",string.upper(f.severity),f.id,f.line,f.reason,#record.findings-1)
                end
                label(row,{Text=detail,Position=UDim2.fromOffset(10,44),Size=UDim2.new(1,-20,0,28),TextWrapped=true,TextSize=11,TextColor3=Color3.fromRGB(179,192,210),TextYAlignment=Enum.TextYAlignment.Top})
        else
            break
        end
    end
    if matched==0 then
        local row=create("Frame",list,{Size=UDim2.new(1,-9,0,60),BackgroundTransparency=1})
        local emptyMessage="No matching items for the selected filter."
        if filterMode==1 and findings==0 then
            if stats.readable==0 then
                emptyMessage="No source with visible code tokens could be analyzed. Status: UNKNOWN. Switch to Unassessed for details."
            elseif stats.skipped>0 or stats.truncated>0 or stats.empty>0 or stats.noTokens>0 then
                emptyMessage="No lexical matches in readable source. Coverage is incomplete; backdoor status remains UNKNOWN."
            else
                emptyMessage="No lexical matches in visible source. Server-side source remains unavailable; this does not establish safety."
            end
        end
        label(row,{Text=emptyMessage,Size=UDim2.fromScale(1,1),TextWrapped=true})
    end
    status.Text=string.format("%s | %d objects | %d remotes | %d/%d code | %d empty | %d no tokens | %d denied\n%d bytes | Rules %d/%d | %d signals | %d errors | +%d / -%d changes",busy and "Scanning" or (running and "Watching" or "Ready"),stats.objects,stats.remotes,stats.readable,stats.scripts,stats.empty,stats.noTokens,stats.skipped,stats.analyzedBytes,ruleTest.passed,ruleTest.total,findings,stats.errors,changeCounts.added,changeCounts.removed)
end

local refreshPending=false
local function scheduleRender()
    if refreshPending or closed or busy then return end
    refreshPending=true
    task.delay(0.4,function()
        refreshPending=false
        render()
    end)
end
local function inspectSafe(obj)
    local ok,result=pcall(inspect,obj)
    if ok then
        records[obj]=result
    else
        stats.errors += 1
    end
end
local function disconnectAll()
    for _, connection in ipairs(connections) do connection:Disconnect() end
    table.clear(connections)
    running=false
end
-- Bounded local change audit. No values, source, network traffic, or remote calls.
local function noteChange(action,obj,prior)
    if busy or closed then return end
    changeCounts[action]+=1
    local observedPath
    if action=="removed" and type(prior)=="string" then
        observedPath=prior
    elseif obj:IsDescendantOf(game) then
        observedPath=pathOf(obj)
    end
    local entry={
        event=action,
        secondsSinceWatch=math.floor((os.clock()-watchStarted)*1000)/1000,
        class=obj.ClassName,
        name=obj.Name,
        path=observedPath,
        pathUnavailable=observedPath==nil
    }
    table.insert(changes,entry)
    if #changes>CHANGE_LIMIT then table.remove(changes,1) end
end

local function watch()
    if running or closed then return end
    running=true
    table.insert(connections,game.DescendantAdded:Connect(function(obj)
        if closed or excluded(obj) or not obj:IsDescendantOf(game) then return end
        if knownObjects[obj] then return end
        knownObjects[obj]=pathOf(obj)
        stats.objects+=1
        noteChange("added",obj)
        inspectSafe(obj)
        scheduleRender()
    end))
    table.insert(connections,game.DescendantRemoving:Connect(function(obj)
        if closed or excluded(obj) then return end
        local prior=knownObjects[obj]
        if not prior then return end
        noteChange("removed",obj,prior)
        knownObjects[obj]=nil
        stats.objects=math.max(0,stats.objects-1)
        records[obj]=nil
        scheduleRender()
    end))
end
local function scan()
    if busy or closed then return end
    busy=true
    disconnectAll()
    records={}
    knownObjects={}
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
    table.clear(changes)
    changeCounts={added=0,removed=0}
    watchStarted=os.clock()
    watch()
    render()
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
    table.clear(changes)
    baseline=nil
    baselineTime=nil
end
function Sentinel.Diagnostics()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    recount()
    return HttpService:JSONEncode({
        version=VERSION,counts=table.clone(stats),ruleTest=ruleTest,serverCoverage="unavailable",
        objectChanges={counts=table.clone(changeCounts),recent=table.clone(changes),limit=CHANGE_LIMIT,
            explanation="Client-observed membership changes since last scan. Normal gameplay, streaming and UI can cause changes. Removed paths may reflect the last observed addition; unavailable paths are flagged."}
    })
end
function Sentinel.GetLastReport()
    return lastReport
end

local playerGui=player:WaitForChild("PlayerGui",10)
if playerGui then
    gui=create("ScreenGui",playerGui,{Name="BloxSentinelClient",ResetOnSpawn=false,DisplayOrder=100,IgnoreGuiInset=false})
    local panel=create("Frame",gui,{AnchorPoint=Vector2.new(0.5,0.5),Position=UDim2.fromScale(0.5,0.5),Size=UDim2.fromScale(0.84,0.78),BackgroundColor3=Color3.fromRGB(14,21,34)})
    corner(panel,12)
    create("UISizeConstraint",panel,{MaxSize=Vector2.new(800,620)})
    label(panel,{Text="BloxSentinel / CLIENT v0.4.1",Position=UDim2.fromOffset(16,12),Size=UDim2.new(1,-32,0,26),TextSize=20,Font=Enum.Font.GothamBold})
    label(panel,{Text="Client-visible inventory | Server findings require verification",Position=UDim2.fromOffset(16,40),Size=UDim2.new(1,-32,0,20),TextSize=12,TextColor3=Color3.fromRGB(150,167,192),TextTruncate=Enum.TextTruncate.AtEnd})
    local controls=create("Frame",panel,{Position=UDim2.fromOffset(16,67),Size=UDim2.new(1,-32,0,34),BackgroundTransparency=1})
    local rescan=button(controls,"Rescan",0,0.16)
    filterButton=button(controls,"Remotes",0.16,0.22)
    local capture=button(controls,"Baseline",0.38,0.17)
    local export=button(controls,"JSON",0.55,0.15)
    local diagnostics=button(controls,"Stats",0.70,0.15)
    local close=button(controls,"Close",0.85,0.15)
    search=create("TextBox",panel,{Position=UDim2.fromOffset(16,112),Size=UDim2.new(1,-32,0,32),PlaceholderText="Filter path, class or rule...",Text="",ClearTextOnFocus=false,BackgroundColor3=Color3.fromRGB(29,41,59),TextColor3=Color3.fromRGB(235,242,255),PlaceholderColor3=Color3.fromRGB(156,170,191),Font=Enum.Font.Gotham,TextSize=13})
    corner(search,6)
    status=label(panel,{Text="Preparing scan...",Position=UDim2.fromOffset(16,151),Size=UDim2.new(1,-32,0,43),TextSize=11,TextWrapped=true,TextColor3=Color3.fromRGB(151,199,240)})
    label(panel,{Text="*Object count reflects snapshot + observed changes. Rescan to refresh.",Position=UDim2.new(0,16,1,-25),Size=UDim2.new(1,-32,0,18),TextSize=10,TextColor3=Color3.fromRGB(150,167,192),TextTruncate=Enum.TextTruncate.AtEnd})
    list=create("ScrollingFrame",panel,{Position=UDim2.fromOffset(16,199),Size=UDim2.new(1,-32,1,-232),BackgroundTransparency=1,BorderSizePixel=0,CanvasSize=UDim2.fromOffset(0,0),AutomaticCanvasSize=Enum.AutomaticSize.Y,ScrollBarThickness=5})
    create("UIListLayout",list,{Padding=UDim.new(0,6),SortOrder=Enum.SortOrder.LayoutOrder})
    rescan.Activated:Connect(Sentinel.Rescan)
    filterButton.Activated:Connect(function()
        filterMode=filterMode%#filters+1
        filterButton.Text=filters[filterMode]
        render()
    end)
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
            status.Text="Compact diagnostics copied. Rescan or change filter to restore counters."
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
