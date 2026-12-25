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
local watchStarted = os.clock()
local baseline = nil
local gui, list, status, search, footer
local filterMode = "Observations"
local filters = {"Observations","Findings","Backdoors","Remotes","Scripts","Unassessed","All","Diff"}
local statsDirty = true
local inventoryRevision = 0
local lastRenderedKey = nil
local probing = false
local probeResults = {}
local probeDiagnostics = nil
local lastProbeSummary = ""

local rules = {
    {id="DYNAMIC_CODE", pattern="loadstring%s*%(", severity="review", description="Dynamic code evaluation; inspect origin and authorization."},
    {id="ASSET_REQUIRE", pattern="require%s*%(%s*%d+", severity="review", description="External asset module dependency; verify ownership and contents."},
    {id="REQUIRE_LOAD_CHAIN", pattern="require%s*%(%s*%d+%s*%)%s*%.", severity="critical", description="CRITICAL: require(assetId).method chain. Classic backdoor loader pattern."},
    {id="KNOWN_BACKDOOR_ASSET_6666666", pattern="require%s*%(%s*6666666%s*%)", severity="critical", description="CRITICAL: Known backdoor asset ID 6666666 (c00lkidd family)."},
    {id="KNOWN_BACKDOOR_ASSET_LOAD", pattern="require%s*%(%s*%d+%s*%)%s*%.%s*load%s*%(", severity="critical", description="CRITICAL: require(NNN).load(...) pattern, common backdoor bootstrap."},
    {id="LOADSTRING_REQUIRE", pattern="loadstring%s*%(%s*require", severity="critical", description="CRITICAL: loadstring(require(...)) chain."},
    {id="HTTP_GET", pattern=":%s*getasync%s*%(", severity="info", description="HTTP read; verify endpoint and usage."},
    {id="HTTP_REQ", pattern=":%s*requestasync%s*%(", severity="info", description="HTTP request; verify endpoint and usage."},
    {id="HTTP_POST", pattern=":%s*postasync%s*%(", severity="info", description="HTTP submission; verify destination and data."},
    {id="ENCODING", pattern="string%s*%.%s*char%s*%(", severity="info", description="Character construction; may be encoding or obfuscation."},
    {id="ENCODING_REV", pattern="string%s*%.%s*reverse%s*%(", severity="info", description="String reverse; often used in obfuscation."},
    {id="ENV_ACCESS", pattern="getfenv%s*%(", severity="info", description="Dynamic environment access; review its purpose."},
    {id="ENV_CHANGE", pattern="setfenv%s*%(", severity="review", description="Dynamic environment modification; review its purpose."},
    {id="ASSET_INSERTION", pattern=":%s*loadasset%s*%(", severity="review", description="Dynamic asset loading; review asset origin."},
    {id="SHARED_STATE", pattern="_g%s*%[", severity="info", description="Global table access; review shared state dependencies."},
    {id="HTTP_JSON_DECODE", pattern=":%s*jsondecode%s*%(", severity="info", description="External or serialized data parsing."},
    {id="SERVER_HANDLER", pattern="%.onserverevent%s*:%s*connect%s*%(", severity="review", description="Server event handler reference."},
    {id="SERVER_CALLBACK", pattern="%.onserverinvoke%s*=", severity="review", description="Server callback reference."},
    {id="WEBHOOK_URL", pattern="discord%.com/api/webhooks", severity="critical", description="CRITICAL: Discord webhook URL. Classic exfiltration endpoint."},
    {id="WEBHOOK_DISCORD", pattern="discord%.gg/", severity="review", description="Discord invite link inside script."},
    {id="EXTERNAL_URL", pattern="https?://[%w%.%-]+", severity="info", description="External URL reference. Review if unexpected."},
}

local KNOWN_BACKDOOR_REMOTE_NAMES = {"backdoor","c00lkidd","lalol","lalolhub","adminpanel","execute","loadstring","exploit"}
local IGNORED_REMOTE_PARENTS = {DefaultChatSystemChatEvents=true, DefaultSoundEvents=true, RobloxReplicatedStorage=true, HDAdminClient=true, __FUNCTION=true}
local IGNORED_REMOTE_NAMES = {AddCharacterLoadedEvent=true, CharacterLoaded=true}
local KNOWN_BACKDOOR_ASSET_IDS = {"6666666","171016405","1463182045"}
local SAFE_REMOTE_PARENTS = {DefaultChatSystemChatEvents=true, DefaultSoundEvents=true, HDAdminClient=true, RobloxReplicatedStorage=true}

local function newBehavior(rL,pL,oL)
    return {groups={},counts={added=0,removed=0},recent={},recentLimit=rL or 120,priorityLimit=pL or 300,otherLimit=oL or 700,priorityGroups=0,otherGroups=0,ungroupedEvents=0,capacityEvents=0}
end
local function categoryFor(c)
    if c=="LocalScript" or c=="ModuleScript" or c=="Script" then return "script" end
    if c=="RemoteEvent" or c=="RemoteFunction" or c=="UnreliableRemoteEvent" then return "remote" end
    return "other"
end
local function keepRecent(l,v,lim) l[#l+1]=v; if #l>lim then table.remove(l,1) end end
local function median(vals)
    if #vals==0 then return nil end
    local cp={} for i,v in ipairs(vals) do cp[i]=v end
    table.sort(cp)
    local i=math.floor((#cp+1)/2)
    return (cp[i]+cp[math.floor(#cp/2)+1])/2
end
local function roundMs(v) if v==nil then return nil end return math.floor(v*1000+0.5)/1000 end
local function observe(e,ev,prior)
    e.counts[ev.event]=e.counts[ev.event]+1
    local cat=categoryFor(ev.class)
    local paired=ev.event=="removed" and type(prior)=="table" and prior.groupKey~=nil
    local key=paired and prior.groupKey or (ev.path and (ev.class.."\0"..ev.path))
    local g=key and e.groups[key] or nil
    if not g and key and not paired then
        local pri=cat~="other"
        local ok=(pri and e.priorityGroups<e.priorityLimit) or (not pri and e.otherGroups<e.otherLimit)
        if ok then
            g={key=key,path=ev.path,name=ev.name,class=ev.class,category=cat,first=ev.secondsSinceWatch,last=ev.secondsSinceWatch,added=0,removed=0,pairs=0,unpairedRemovals=0,changedRemovalPaths=0,lifetimes={},gaps={}}
            e.groups[key]=g
            if pri then e.priorityGroups+=1 else e.otherGroups+=1 end
        else e.capacityEvents+=1 end
    end
    if not g then e.ungroupedEvents+=1
    else
        g.last=ev.secondsSinceWatch
        if ev.sourceStatus then g.lastSourceStatus=ev.sourceStatus end
        if ev.event=="added" then
            g.added+=1
            if g.lastAdded~=nil then keepRecent(g.gaps,math.max(0,ev.secondsSinceWatch-g.lastAdded),24) end
            g.lastAdded=ev.secondsSinceWatch
        else
            g.removed+=1
            if paired and type(prior.started)=="number" and prior.started<=ev.secondsSinceWatch then
                g.pairs+=1
                local el=ev.secondsSinceWatch-prior.started
                keepRecent(g.lifetimes,el,24)
                ev.visibleSeconds=roundMs(el)
                ev.additionPath=prior.path
                if ev.path and ev.path~=prior.path then g.changedRemovalPaths+=1 end
            else g.unpairedRemovals+=1 end
        end
    end
    keepRecent(e.recent,ev,e.recentLimit)
    if ev.event=="added" then return {path=ev.path,started=ev.secondsSinceWatch,groupKey=g and g.key or nil} end
    return nil
end
local function observationRows(e,lim)
    local rows={}
    local rep,sG,rG=0,0,0
    for _,g in pairs(e.groups) do
        local cyc=g.added>=2 and g.pairs>=2
        if cyc then rep+=1 end
        if g.category=="script" then sG+=1 end
        if g.category=="remote" then rG+=1 end
        rows[#rows+1]={path=g.path,name=g.name,class=g.class,category=g.category,
            classification=cyc and "repeated_lifecycle" or (g.category=="script" and "script_lifecycle" or (g.category=="remote" and "remote_lifecycle" or "object_lifecycle")),
            added=g.added,removed=g.removed,pairedLifetimes=g.pairs,unpairedRemovals=g.unpairedRemovals,
            changedRemovalPaths=g.changedRemovalPaths,firstSeconds=g.first,lastSeconds=g.last,
            medianVisibleSeconds=roundMs(median(g.lifetimes)),lifetimeSampleCount=#g.lifetimes,
            medianArrivalGapSeconds=roundMs(median(g.gaps)),gapSampleCount=#g.gaps,
            lastSourceStatus=g.lastSourceStatus,repeated=cyc}
    end
    local function rk(r) if r.category~="other" then return r.repeated and 0 or 1 end return r.repeated and 2 or 3 end
    table.sort(rows,function(a,b)
        local ap,bp=rk(a),rk(b)
        if ap~=bp then return ap<bp end
        if a.lastSeconds~=b.lastSeconds then return a.lastSeconds>b.lastSeconds end
        if a.path~=b.path then return a.path<b.path end
        return a.class<b.class
    end)
    local tot=#rows
    if lim then while #rows>lim do rows[#rows]=nil end end
    return {groups=rows,groupCount=tot,repeatedGroups=rep,scriptGroups=sG,remoteGroups=rG,omittedGroups=tot-#rows,ungroupedEvents=e.ungroupedEvents,capacityEvents=e.capacityEvents,retainedEvents=#e.recent,totalEvents=e.counts.added+e.counts.removed}
end

local function checkBehavior()
    local tests={}
    local function ev(e,a,t,c,n,p,pr) return observe(e,{event=a,secondsSinceWatch=t,class=c,name=n,path=p},pr) end
    tests[1]=function()
        local e=newBehavior() local path="mock.voice" local t={1.685,6.736,11.869,16.93,21.067,27.133,33.266,39.331,43.464,49.53,53.65} local st=nil
        for i,v in ipairs(t) do
            if i%2==1 then st=ev(e,"added",v,"Sound","Voice",path) else ev(e,"removed",v,"Sound","Voice",path,st); st=nil end
            if i==2 then ev(e,"added",7.882,"LocalScript","Camera","mock.camera") end
        end
        local sm=observationRows(e) local s=nil
        for _,r in ipairs(sm.groups) do if r.class=="Sound" then s=r end end
        return s and s.pairedLifetimes==5 and s.repeated and s.added==6 and s.removed==5 and s.medianVisibleSeconds==6.065 and s.medianArrivalGapSeconds==10.186 and sm.scriptGroups==1 and sm.repeatedGroups==1
    end
    tests[2]=function()
        local e=newBehavior() local a=ev(e,"added",0,"Sound","A","mock.same") local b=ev(e,"added",1,"Sound","A","mock.same")
        ev(e,"removed",2,"Sound","A","mock.same",b) ev(e,"removed",4,"Sound","A","mock.same",a)
        local r=observationRows(e).groups[1] return r.pairedLifetimes==2 and r.medianVisibleSeconds==2.5
    end
    tests[3]=function() local e=newBehavior() ev(e,"removed",1,"Script","Existing","mock.existing",true) local r=observationRows(e).groups[1] return r.unpairedRemovals==1 and r.pairedLifetimes==0 and r.medianVisibleSeconds==nil end
    tests[4]=function() local e=newBehavior() ev(e,"removed",1,"Sound","Unknown",nil,true) ev(e,"removed",2,"Sound","Unknown",nil,true) return observationRows(e).groupCount==0 and e.ungroupedEvents==2 end
    tests[5]=function()
        local e=newBehavior(2,1,1) ev(e,"added",0,"Sound","A","mock.a") ev(e,"added",1,"Sound","B","mock.b") ev(e,"added",2,"LocalScript","S","mock.s") ev(e,"added",3,"RemoteEvent","R","mock.r")
        return observationRows(e).groupCount==2 and e.capacityEvents==2 and #e.recent==2 and e.recent[1].secondsSinceWatch==2
    end
    tests[6]=function()
        local e=newBehavior() local a=ev(e,"added",1,"RemoteEvent","R","mock.old") ev(e,"removed",4,"RemoteEvent","R","mock.new",a)
        local r=observationRows(e).groups[1] return r.path=="mock.old" and r.pairedLifetimes==1 and r.changedRemovalPaths==1 and r.medianVisibleSeconds==3
    end
    tests[7]=function() local e=newBehavior() ev(e,"added",1,"Sound","S","mock.sound") ev(e,"added",2,"Sound","S","mock.sound") ev(e,"added",3,"Sound","S","mock.sound") return not observationRows(e).groups[1].repeated end
    tests[8]=function() local e=newBehavior() ev(e,"added",1,"LocalScript","S","mock.script") ev(e,"added",2,"RemoteFunction","R","mock.remote") local r=observationRows(e,1) return r.groupCount==2 and r.omittedGroups==1 and r.scriptGroups==1 and r.remoteGroups==1 end
    local p,f=0,{}
    for i,t in ipairs(tests) do local ok,res=pcall(t) if ok and res then p+=1 else f[#f+1]=i end end
    return {passed=p,total=#tests,failed=f}
end
local behavior=newBehavior()
local behaviorTest=checkBehavior()

local function pathOf(obj)
    local parts={} local cur=obj
    while cur and cur~=game do table.insert(parts,1,"["..string.format("%q",cur.Name).."]") cur=cur.Parent end
    return "game"..table.concat(parts)
end
local function isRemote(obj) return obj:IsA("RemoteEvent") or obj:IsA("RemoteFunction") or obj:IsA("UnreliableRemoteEvent") end

local function mask(src)
    local out={} local i,st=1,1 local n=#src
    local function longOpen(at)
        if src:byte(at)~=91 then return nil end
        local j=at+1 while src:byte(j)==61 do j+=1 end
        if src:byte(j)==91 then return j+1,j-at-1 end
        return nil
    end
    local function app(f,l)
        if f>st then table.insert(out,src:sub(st,f-1)) end
        table.insert(out,(src:sub(f,l):gsub("[^\r\n]"," ")))
        st=l+1 i=st
    end
    while i<=n do
        local c=src:byte(i)
        if c==45 and src:byte(i+1)==45 then
            local af,eq=longOpen(i+2)
            if af then local _,l=src:find("]"..string.rep("=",eq).."]",af,true) app(i,l or n)
            else local l=(src:find("\n",i+2,true) or (n+1))-1 app(i,l) end
        elseif c==34 or c==39 or c==96 then
            local j=i+1 while j<=n do local b=src:byte(j) if b==92 then j+=2 elseif b==c then break else j+=1 end end
            app(i,math.min(j,n))
        elseif c==91 then
            local af,eq=longOpen(i)
            if af then local _,l=src:find("]"..string.rep("=",eq).."]",af,true) app(i,l or n) else i+=1 end
        else i+=1 end
    end
    if st<=n then table.insert(out,src:sub(st)) end
    return table.concat(out)
end
local function linesOf(s) local r={1} for p in s:gmatch("()\n") do r[#r+1]=p+1 end return r end
local function lineAt(ls,p) local lo,hi=1,#ls while lo<hi do local m=math.floor((lo+hi+1)/2) if ls[m]<=p then lo=m else hi=m-1 end end return lo end
local function analyzeSource(src)
    if not src:find("%S") then return {},"empty" end
    local m=mask(src) if not m:find("%S") then return {},"no_tokens" end
    local code=string.lower(m) local ls=linesOf(src) local f,seen={},{}
    for _,r in ipairs(rules) do
        local off=1 while #f<100 do
            local a,b=code:find(r.pattern,off) if not a then break end
            local ln=lineAt(ls,a) local k=r.id..":"..ln
            if not seen[k] then seen[k]=true f[#f+1]={id=r.id,severity=r.severity,line=ln,reason=r.description} end
            off=math.max(a+1,b+1)
        end
    end
    return f,"readable"
end

local function checkRules()
    local cases={
        {source="  \t\n ",expected=0,status="empty"},
        {source="-- loadstring(fake)\n-- require(123456)",expected=0,status="no_tokens"},
        {source="local text = 'loadstring(fake)'",expected=0,status="readable"},
        {source="local answer = 42",expected=0,status="readable"},
        {source="local x = loadstring\n (value)",expected=1,status="readable",id="DYNAMIC_CODE"},
        {source="local x = require(123456)",expected=1,status="readable",id="ASSET_REQUIRE"},
        {source="require(123456).load('x')",expected=3,status="readable"},
        {source="require(6666666)",expected=2,status="readable"},
    }
    local p=0
    for _,c in ipairs(cases) do local ok,it,st=pcall(analyzeSource,c.source) if ok and st==c.status and #it==c.expected and (not c.id or it[1].id==c.id) then p+=1 end end
    return {passed=p,total=#cases}
end
local ruleTest=checkRules()

local function checkBackdoorSignatures()
    local findings={} local rs=game:GetService("ReplicatedStorage") local pid=game.PlaceId
    if pid and pid>0 then
        local nm="lh"..tostring(pid/6666*1337*pid)
        local f=rs:FindFirstChild(nm)
        if f then findings[#findings+1]={id="LALOL_BACKDOOR_REMOTE",severity="critical",path=pathOf(f),reason="LALOL Hub backdoor remote signature in ReplicatedStorage"} end
    end
    for _,obj in ipairs(game:GetDescendants()) do
        if isRemote(obj) then
            local pn=obj.Parent and obj.Parent.Name or ""
            local gp=obj.Parent and obj.Parent.Parent and obj.Parent.Parent.Name or ""
            if not (IGNORED_REMOTE_PARENTS[pn] or IGNORED_REMOTE_PARENTS[gp] or IGNORED_REMOTE_NAMES[obj.Name]) then
                local lo=string.lower(obj.Name)
                for _,kn in ipairs(KNOWN_BACKDOOR_REMOTE_NAMES) do
                    if lo==kn then findings[#findings+1]={id="KNOWN_BACKDOOR_REMOTE_NAME",severity="review",path=pathOf(obj),reason="Remote name matches known backdoor pattern: "..kn} break end
                end
            end
        end
    end
    for _,obj in ipairs(game:GetDescendants()) do
        if obj:IsA("LuaSourceContainer") then
            local ok,src=pcall(function() return obj.Source end)
            if ok and type(src)=="string" then
                for _,aid in ipairs(KNOWN_BACKDOOR_ASSET_IDS) do
                    if src:find("require%s*%(%s*"..aid.."%s*%)") then findings[#findings+1]={id="KNOWN_BACKDOOR_ASSET",severity="critical",path=pathOf(obj),reason="References known backdoor asset ID: "..aid} break end
                end
            end
        end
    end
    for _,obj in ipairs(game:GetDescendants()) do
        if obj:IsA("StringValue") and type(obj.Value)=="string" and #obj.Value>0 and #obj.Value<50000 then
            local v=obj.Value
            if v:find("require%s*%(%s*%d+%s*%)") or v:find("loadstring%s*%(") or v:find("HttpGet%s*%(") or v:find("string%s*%.%s*char") or v:find("FireServer") or v:find("InvokeServer") then
                findings[#findings+1]={id="HIDDEN_PAYLOAD_STRING",severity="critical",path=pathOf(obj),reason="StringValue contains code-like content (possible hidden payload)"}
            end
        end
    end
    return findings
end

local PROBE_PREFIX = "_bs_probe_"

local function probeRemotes()
    local findings={} local remotes={} local seen={}
    for _,obj in ipairs(game:GetDescendants()) do
        if isRemote(obj) and not seen[obj] then
            seen[obj]=true
            local pn=obj.Parent and obj.Parent.Name or ""
            local gp=obj.Parent and obj.Parent.Parent and obj.Parent.Parent.Name or ""
            if not (SAFE_REMOTE_PARENTS[pn] or SAFE_REMOTE_PARENTS[gp] or obj.Name=="__FUNCTION") then
                remotes[#remotes+1]=obj
            end
        end
    end

    local markersSeen={}
    local markerConn=game.DescendantAdded:Connect(function(obj)
        if closed then return end
        if obj.Name and obj.Name:sub(1,10)==PROBE_PREFIX then markersSeen[obj.Name]=obj end
    end)

    local rs=game:GetService("ReplicatedStorage")
    local probed={} local markerList={} local sent=0
    for i,rem in ipairs(remotes) do
        if closed then break end
        local marker=PROBE_PREFIX..i.."_"..math.random(100000,999999)
        local payloads={
            "a=Instance.new('StringValue',game:GetService('ReplicatedStorage'))a.Name='"..marker.."'",
            "a=Instance.new('Model',workspace)a.Name='"..marker.."'",
            "local a=Instance.new('StringValue',game.ReplicatedStorage);a.Name='"..marker.."'",
        }
        local fired=false
        for _,pl in ipairs(payloads) do
            local ok=pcall(function()
                if rem:IsA("RemoteEvent") then rem:FireServer(pl)
                elseif rem:IsA("RemoteFunction") then task.spawn(function() pcall(function() rem:InvokeServer(pl) end) end) end
            end)
            if ok then sent+=1 fired=true end
        end
        if fired then probed[marker]=rem markerList[#markerList+1]=marker end
        if i%10==0 then
            if status then status.Text="Probing remotes "..i.." / "..#remotes end
            task.wait()
        end
    end

    for iter=1,20 do
        if closed then break end
        task.wait(0.5)
        for _,marker in ipairs(markerList) do
            if not markersSeen[marker] then
                local f=rs:FindFirstChild(marker,true) or workspace:FindFirstChild(marker,true)
                if f then markersSeen[marker]=f end
            end
        end
    end
    markerConn:Disconnect()

    local seenCount=0
    for markerName,obj in pairs(markersSeen) do
        seenCount+=1
        local foundRem=nil
        for _,marker in ipairs(markerList) do
            if markerName:find(marker,1,true) then foundRem=probed[marker] break end
        end
        pcall(function() obj:Destroy() end)
        if foundRem then
            local rp="unknown" pcall(function() rp=pathOf(foundRem) end)
            findings[#findings+1]={id="BEHAVIORAL_BACKDOOR",severity="critical",path=rp,reason="CONFIRMED: Remote executed arbitrary Lua code. This is a backdoor."}
            probeResults[foundRem]=true
        else
            findings[#findings+1]={id="BEHAVIORAL_BACKDOOR_UNKNOWN",severity="critical",path=markerName,reason="Unknown source created probe marker. Manual review needed."}
        end
    end

    for _,marker in ipairs(markerList) do
        if not markersSeen[marker] then
            local f=rs:FindFirstChild(marker,true) or workspace:FindFirstChild(marker,true)
            if f then
                pcall(function() f:Destroy() end)
                local rem=probed[marker]
                local rp="unknown" pcall(function() rp=pathOf(rem) end)
                findings[#findings+1]={id="BEHAVIORAL_BACKDOOR",severity="critical",path=rp,reason="CONFIRMED: Remote executed arbitrary Lua code (final scan)."}
                probeResults[rem]=true
                seenCount+=1
            end
        end
    end

    return findings,{totalRemotes=#remotes,sentPayloads=sent,markersTracked=#markerList,markersSeenCount=seenCount,markersFound=#findings}
end

local function excluded(obj)
    local cur=obj
    while cur and cur~=game and cur~=player do
        if cur==gui then return true end
        local ok,isGui=pcall(function() return cur:IsA("ScreenGui") end)
        if ok and isGui then
            local n=cur.Name
            if n=="ConfirmProbe" or n=="BloxSentinelClient" then return true end
        end
        cur=cur.Parent
    end
    return false
end

local function inspect(obj)
    if excluded(obj) then return nil end
    local rem=isRemote(obj) local sc=obj:IsA("LuaSourceContainer")
    if not rem and not sc then return nil end
    local item={name=obj.Name,path=pathOf(obj),class=obj.ClassName,kind=rem and "remote" or "script",findings={}}
    if rem then
        item.sourceStatus="not_applicable"
        item.note="Remote exists; not proof of a vulnerability. Server handler not visible from client."
    else
        local ok,src=pcall(function() return obj.Source end)
        if ok and type(src)=="string" then
            item.sourceBytes=#src
            local smp=src:sub(1,MAX_SOURCE)
            local f,st=analyzeSource(smp)
            item.findings=f item.sourceStatus=st
            if st=="readable" then item.analyzedBytes=#smp if #src>MAX_SOURCE then item.sourceStatus="truncated" end
            elseif st=="empty" then item.note="Source is empty or whitespace. No code could be inspected."
            else item.note="No tokens outside comments/literals in sampled source. Could be a placeholder; not assessed." end
            item.sourceTruncated=#src>MAX_SOURCE
        else item.sourceStatus="unavailable" item.note="Source is restricted in this execution context." end
    end
    return item
end

local function recount()
    if not statsDirty then return end
    statsDirty=false
    stats.signals=0 stats.criticals=0
    stats.remotes,stats.scripts,stats.readable,stats.skipped,stats.truncated=0,0,0,0,0
    stats.empty,stats.noTokens,stats.sourceBytes,stats.analyzedBytes=0,0,0,0
    for _,r in pairs(records) do
        stats.signals+=#r.findings
        for _,f in ipairs(r.findings) do if f.severity=="critical" then stats.criticals+=1 end end
        if r.kind=="remote" then stats.remotes+=1
        elseif r.kind~="backdoor" then
            stats.scripts+=1
            stats.sourceBytes+=r.sourceBytes or 0
            stats.analyzedBytes+=r.analyzedBytes or 0
            if r.sourceStatus=="unavailable" then stats.skipped+=1
            elseif r.sourceStatus=="empty" then stats.empty+=1
            elseif r.sourceStatus=="no_tokens" then stats.noTokens+=1
            else stats.readable+=1 if r.sourceStatus=="truncated" then stats.truncated+=1 end end
        end
    end
end

local function orderedRecords()
    local res={} for _,r in pairs(records) do res[#res+1]=r end
    table.sort(res,function(a,b)
        local function pr(r) local best=0 for _,f in ipairs(r.findings) do if f.severity=="critical" then return 3 end if f.severity=="review" and best<2 then best=2 end end if #r.findings>0 and best<1 then best=1 end return best end
        local ap,bp=pr(a),pr(b)
        if ap~=bp then return ap>bp end
        if #a.findings~=#b.findings then return #a.findings>#b.findings end
        if a.path~=b.path then return a.path<b.path end
        return a.class<b.class
    end)
    return res
end
local function refreshRecords()
    local ch=false
    for obj,r in pairs(records) do
        if typeof(obj)=="Instance" then
            if obj:IsDescendantOf(game) then
                local np=pathOf(obj)
                if np~=r.path or obj.Name~=r.name then r.name=obj.Name r.path=np ch=true end
            else records[obj]=nil ch=true end
        end
    end
    if ch then statsDirty=true inventoryRevision+=1 end
end

local BASELINE_FORMAT="BloxSentinel-reference-1"
local BASELINE_MAX_ROWS=120000
local BASELINE_MAX_BYTES=14000000
local coverageStates={readable=true,truncated=true,empty=true,no_tokens=true,unavailable=true,not_applicable=true,unknown=true}
local function inventoryKey(c,p) return c.."\0"..p end
local function newSnapshotRow(c,p) return {class=c,path=p,kind=categoryFor(c),count=0,coverage={}} end
local function snapshotFromInventory(inv)
    local res={}
    for _,r in pairs(inv) do
        local k=inventoryKey(r.class,r.path)
        local row=res[k] if not row then row=newSnapshotRow(r.class,r.path) res[k]=row end
        row.count+=1
        local st=coverageStates[r.sourceStatus] and r.sourceStatus or "unknown"
        row.coverage[st]=(row.coverage[st] or 0)+1
    end
    return res
end
local function sortedSnapshot(map)
    local rows={} for _,r in pairs(map) do rows[#rows+1]=r end
    table.sort(rows,function(a,b) if a.path~=b.path then return a.path<b.path end return a.class<b.class end)
    return rows
end
local function isWhole(v) return type(v)=="number" and v>=0 and v<=9007199254740991 and v==math.floor(v) end
local function validateReference(v)
    if type(v)~="table" or v.format~=BASELINE_FORMAT or type(v.rows)~="table" then return nil,"Invalid reference format." end
    if not isWhole(v.placeId) or not isWhole(v.gameId) or type(v.capturedAtUTC)~="string" or #v.capturedAtUTC>80 or #v.rows>BASELINE_MAX_ROWS then return nil,"Invalid reference metadata or too many rows." end
    local res,tot,vis={},0,0
    for k in pairs(v.rows) do if not isWhole(k) or k<1 or k>#v.rows then return nil,"Reference rows must be an array." end vis+=1 end
    if vis~=#v.rows then return nil,"Reference rows are incomplete." end
    for _,r in ipairs(v.rows) do
        if type(r)~="table" or type(r.class)~="string" or categoryFor(r.class)=="other" or type(r.path)~="string" or #r.path<1 or #r.path>8192 or not isWhole(r.count) or r.count<1 or r.count>10000000 or type(r.coverage)~="table" then return nil,"Invalid reference row." end
        local k=inventoryKey(r.class,r.path) if res[k] then return nil,"Duplicate path/class row." end
        local cl=newSnapshotRow(r.class,r.path) cl.count=r.count local sum=0
        for st,c in pairs(r.coverage) do if not coverageStates[st] or not isWhole(c) or c>r.count then return nil,"Invalid source coverage values." end sum+=c if c>0 then cl.coverage[st]=c end end
        if sum~=r.count then return nil,"Reference source counts do not match inventory." end
        tot+=r.count if tot>10000000 then return nil,"Reference instance count exceeds limit." end
        res[k]=cl
    end
    return res,{capturedAtUTC=v.capturedAtUTC,placeId=v.placeId,gameId=v.gameId,rows=#v.rows,instances=tot}
end
local function sameCoverage(a,b) for st in pairs(coverageStates) do if (a[st] or 0)~=(b[st] or 0) then return false end end return true end
local function compareReferences(ref,cur)
    local res={added={},removed={},coverageChanged={},rows={},unchangedPaths=0,addedInstances=0,removedInstances=0}
    local function ch(act,old,new,cnt)
        local row=new or old
        local it={change=act,class=row.class,path=row.path,kind=row.kind,count=cnt,previousCount=old and old.count or 0,currentCount=new and new.count or 0,previousCoverage=old and old.coverage or {},currentCoverage=new and new.coverage or {}}
        res.rows[#res.rows+1]=it res[act][#res[act]+1]=it
    end
    for k,new in pairs(cur) do
        local old=ref[k] local d=new.count-(old and old.count or 0)
        if d>0 then ch("added",old,new,d) res.addedInstances+=d
        elseif d==0 then if sameCoverage(old.coverage,new.coverage) then res.unchangedPaths+=1 else ch("coverageChanged",old,new,0) end end
    end
    for k,old in pairs(ref) do
        local new=cur[k] local d=old.count-(new and new.count or 0)
        if d>0 then ch("removed",old,new,d) res.removedInstances+=d end
    end
    local function ls(a,b) if a.kind~=b.kind then return a.kind=="remote" end if a.change~=b.change then return a.change<b.change end if a.path~=b.path then return a.path<b.path end return a.class<b.class end
    table.sort(res.rows,ls) table.sort(res.added,ls) table.sort(res.removed,ls) table.sort(res.coverageChanged,ls)
    return res
end
local function referenceSummary(r)
    if not r then return nil end
    return {capturedAtUTC=r.capturedAtUTC,referencePlaceId=r.referencePlaceId,differentPlace=r.differentPlace,referencePaths=r.referencePaths,addedPaths=#r.added,removedPaths=#r.removed,coverageChangedPaths=#r.coverageChanged,addedInstances=r.addedInstances,removedInstances=r.removedInstances,unchangedPaths=r.unchangedPaths}
end
local function checkReference()
    local function mk(c,p,st) return {class=c,path=p,sourceStatus=st} end
    local ref=snapshotFromInventory({mk("RemoteEvent","demo.r","not_applicable"),mk("Script","demo.s","empty"),mk("Script","demo.s","empty"),mk("LocalScript","demo.old","empty")})
    local cur=snapshotFromInventory({mk("RemoteEvent","demo.r","not_applicable"),mk("Script","demo.s","empty"),mk("LocalScript","demo.new","empty")})
    local tests={
        function() local d=compareReferences(ref,cur) return d.addedInstances==1 and d.removedInstances==2 and #d.added==1 and #d.removed==2 and d.unchangedPaths==1 end,
        function() local a=snapshotFromInventory({mk("ModuleScript","demo.m","empty")}) local b=snapshotFromInventory({mk("ModuleScript","demo.m","readable")}) local d=compareReferences(a,b) return #d.coverageChanged==1 and #d.added==0 and #d.removed==0 end,
        function() local d=compareReferences(ref,ref) return #d.rows==0 and d.unchangedPaths==3 end,
        function() local map,meta=validateReference({format=BASELINE_FORMAT,placeId=1,gameId=2,capturedAtUTC="sample",rows=sortedSnapshot(ref)}) return map~=nil and meta.rows==3 and meta.instances==4 and #compareReferences(ref,map).rows==0 end,
        function() local row=sortedSnapshot(ref)[1] return validateReference({format=BASELINE_FORMAT,placeId=1,gameId=2,capturedAtUTC="sample",rows={row,row}})==nil end,
        function() local row={class="Script",path="demo.bad",count=2,coverage={empty=1}} return validateReference({format=BASELINE_FORMAT,placeId=1,gameId=2,capturedAtUTC="sample",rows={row}})==nil end,
        function() return validateReference({format="wrong",rows={}})==nil end,
    }
    local p,f=0,{} for i,t in ipairs(tests) do local ok,v=pcall(t) if ok and v then p+=1 else f[#f+1]=i end end
    return {passed=p,total=#tests,failed=f}
end
local referenceTest=checkReference()
local baselineMeta=nil local baselineRevision=0
local function snapshot() return snapshotFromInventory(records) end
local function compareSnapshot()
    if not baseline then return nil end
    local r=compareReferences(baseline,snapshot())
    r.capturedAtUTC=baselineMeta.capturedAtUTC r.referencePlaceId=baselineMeta.placeId
    r.differentPlace=baselineMeta.placeId~=game.PlaceId or baselineMeta.gameId~=game.GameId
    r.referencePaths=baselineMeta.rows
    r.note="Reference is user-selected, not verified clean."
    return r
end

local function makeReport()
    recount()
    local report={
        tool="BloxSentinel Client",version=VERSION,
        timestampUTC=os.date("!%Y-%m-%dT%H:%M:%SZ"),
        placeId=game.PlaceId,gameId=game.GameId,
        scope="client-visible instances only + signature + behavioral probe",
        confirmation="UNKNOWN: server source is not assessed by this tool.",
        findingInterpretation=stats.readable==0 and "No source was readable; zero findings is unassessed." or "Only accessible source was analyzed.",
        limitations={"Server-only descendants and handlers are not accessible.","Source checks are lexical heuristics.","Behavioral probe fires remotes; only run on authorized games."},
        counts=table.clone(stats),inventory=orderedRecords(),
        probeDiagnostics=probeDiagnostics,
        probeResults=(function() local r={} for rem in pairs(probeResults) do r[#r+1]=pathOf(rem) end return r end)(),
        coverage={completeClientSource=stats.readable-stats.truncated,partialClientSource=stats.truncated,inaccessibleClientSource=stats.skipped,emptyClientSource=stats.empty,noVisibleTokens=stats.noTokens,returnedSourceBytes=stats.sourceBytes,analyzedSourceBytes=stats.analyzedBytes,syntheticRuleTest=ruleTest,serverCoverage="not available"},
        baselineComparison=(function() local r=compareSnapshot() if r then r.rows=nil end return r end)(),
        referenceTest=referenceTest,behaviorTest=behaviorTest,observations=observationRows(behavior),
        objectChanges={counts=table.clone(behavior.counts),recent=table.clone(behavior.recent),limit=behavior.recentLimit},
        observationLimitations="Client-visible changes after the most recent completed scan."
    }
    return HttpService:JSONEncode(report)
end

local function create(c,p,pr) local v=Instance.new(c) for k,val in pairs(pr or {}) do v[k]=val end v.Parent=p return v end
local function corner(p,r) create("UICorner",p,{CornerRadius=UDim.new(0,r)}) end
local function label(p,pr) local d={BackgroundTransparency=1,TextColor3=Color3.fromRGB(225,232,244),Font=Enum.Font.Gotham,TextSize=13,TextXAlignment=Enum.TextXAlignment.Left} for k,v in pairs(pr) do d[k]=v end return create("TextLabel",p,d) end
local function button(p,t,x,w) local b=create("TextButton",p,{Text=t,Position=UDim2.new(x,0,0,0),Size=UDim2.new(w,-5,1,0),BackgroundColor3=Color3.fromRGB(39,55,77),TextColor3=Color3.fromRGB(235,242,255),Font=Enum.Font.GothamSemibold,TextSize=12,AutoButtonColor=true}) corner(b,6) return b end

local function updateStatus()
    if not status or closed or busy then return end
    recount()
    local st=running and "Watching" or "Ready"
    local c1=string.format("%s | %d objects | %d remotes | %d scripts",st,stats.objects,stats.remotes,stats.scripts)
    local c2=string.format("Source: %d assessed | %d empty | %d denied | %d bytes",stats.readable,stats.empty,stats.skipped,stats.analyzedBytes)
    local c3=string.format("Signals: %d | Critical: %d | Backdoors: %d | Tests %d/%d %d/%d %d/%d | Errors: %d",stats.signals,stats.criticals,stats.backdoors,ruleTest.passed,ruleTest.total,behaviorTest.passed,behaviorTest.total,referenceTest.passed,referenceTest.total,stats.errors)
    if lastProbeSummary~="" then c3=c3.."\n"..lastProbeSummary end
    status.Text=c1.."\n"..c2.."\n"..c3
end
local function showEmpty(t) local r=create("Frame",list,{Size=UDim2.new(1,-9,0,85),BackgroundTransparency=1}) label(r,{Text=t,Size=UDim2.fromScale(1,1),TextWrapped=true,TextYAlignment=Enum.TextYAlignment.Top}) end
local function displaySource(st)
    local n={empty="UNASSESSED / Empty source",no_tokens="UNASSESSED / No code tokens",unavailable="UNASSESSED / Access denied",truncated="PARTIAL / Code sample",readable="Code analyzed",not_applicable="Remote inventory"}
    return n[st] or "Source status unknown"
end
local function addRow(idx,hd,path,det,tone)
    local r=create("Frame",list,{LayoutOrder=idx,Size=UDim2.new(1,-9,0,92),BackgroundColor3=Color3.fromRGB(24,34,49)}) corner(r,7)
    label(r,{Text=hd,Position=UDim2.fromOffset(10,6),Size=UDim2.new(1,-82,0,17),TextTruncate=Enum.TextTruncate.AtEnd,Font=Enum.Font.GothamSemibold,TextColor3=tone or Color3.fromRGB(225,232,244)})
    local cb=create("TextButton",r,{Text="Path",Position=UDim2.new(1,-66,0,5),Size=UDim2.fromOffset(57,20),BackgroundColor3=Color3.fromRGB(42,64,88),TextColor3=Color3.fromRGB(225,232,244),Font=Enum.Font.Gotham,TextSize=11}) corner(cb,4)
    cb.Activated:Connect(function()
        if type(setclipboard)=="function" then local ok=pcall(setclipboard,path) if ok then status.Text="Path copied." return end end
        print("[BloxSentinel path] "..path) status.Text="Path printed to output."
    end)
    label(r,{Text=path,Position=UDim2.fromOffset(10,27),Size=UDim2.new(1,-20,0,25),TextColor3=Color3.fromRGB(147,181,219),TextWrapped=true,TextYAlignment=Enum.TextYAlignment.Top,TextSize=11})
    label(r,{Text=det,Position=UDim2.fromOffset(10,55),Size=UDim2.new(1,-20,0,34),TextWrapped=true,TextSize=11,TextColor3=Color3.fromRGB(179,192,210),TextYAlignment=Enum.TextYAlignment.Top})
end

local function render(force)
    if closed or busy or not list then return end
    updateStatus()
    local q=string.lower(search.Text)
    local rev=filterMode=="Observations" and (behavior.counts.added+behavior.counts.removed) or inventoryRevision
    local key=filterMode.."\0"..q.."\0"..tostring(rev).."\0"..tostring(baselineRevision)
    if not force and key==lastRenderedKey then return end
    lastRenderedKey=key
    for _,ch in ipairs(list:GetChildren()) do if ch:IsA("Frame") then ch:Destroy() end end
    local shown,matched=0,0
    if filterMode=="Observations" then
        local sm=observationRows(behavior)
        for _,it in ipairs(sm.groups) do
            local hay=string.lower(it.path.." "..it.class.." "..it.category.." "..it.classification)
            if q=="" or string.find(hay,q,1,true) then
                matched+=1
                if shown<LIMIT then
                    shown+=1
                    local tag=it.repeated and "Repeated lifecycle" or (it.category=="script" and "Script lifecycle" or (it.category=="remote" and "Remote lifecycle" or "Object lifecycle"))
                    local dt={string.format("+%d / -%d | %d paired lifetimes",it.added,it.removed,it.pairedLifetimes)}
                    if it.medianVisibleSeconds then dt[#dt+1]=string.format("median visible %.2fs",it.medianVisibleSeconds) end
                    if it.medianArrivalGapSeconds then dt[#dt+1]=string.format("arrival gap %.2fs",it.medianArrivalGapSeconds) end
                    if it.lastSourceStatus then dt[#dt+1]=displaySource(it.lastSourceStatus) end
                    if it.unpairedRemovals>0 then dt[#dt+1]=tostring(it.unpairedRemovals).." unpaired" end
                    local tone=it.category=="script" or it.category=="remote"
                    addRow(shown,tag.." | "..it.class.." / "..it.name,it.path,table.concat(dt," | "),tone and Color3.fromRGB(159,207,240) or nil)
                end
            end
        end
        if matched==0 then showEmpty(q~="" and "No observations match this filter." or "Waiting for client-visible changes after the scan.") end
        footer.Text=string.format("%d/%d shown | %d repeating paths | %d script groups | %d remote groups | %d ungrouped events",shown,matched,sm.repeatedGroups,sm.scriptGroups,sm.remoteGroups,sm.ungroupedEvents)
    elseif filterMode=="Backdoors" then
        local sel={}
        for _,r in pairs(records) do
            local isB=r.kind=="backdoor"
            if not isB then for _,f in ipairs(r.findings) do if f.severity=="critical" then isB=true break end end end
            if isB then
                local keep=q==""
                if not keep then
                    local w={r.path,r.class,r.sourceStatus or ""} for _,f in ipairs(r.findings) do w[#w+1]=f.id w[#w+1]=f.severity end
                    keep=string.find(string.lower(table.concat(w," ")),q,1,true)~=nil
                end
                if keep then sel[#sel+1]=r end
            end
        end
        table.sort(sel,function(a,b) if #a.findings~=#b.findings then return #a.findings>#b.findings end if a.path~=b.path then return a.path<b.path end return a.class<b.class end)
        matched=#sel
        for i=1,math.min(LIMIT,matched) do
            local r=sel[i] local det=displaySource(r.sourceStatus or "unknown")
            if r.kind=="backdoor" then det="CONFIRMED BACKDOOR | "..(r.note or "Remote executed arbitrary code")
            elseif #r.findings>0 then local f=r.findings[1] det=string.format("CRITICAL | %s | %s (+%d more)",f.id,f.reason,#r.findings-1) end
            addRow(i,r.class.." | "..r.name,r.path,det,Color3.fromRGB(255,120,120)) shown=i
        end
        if matched==0 then showEmpty("No backdoor findings yet. Run Probe to test remotes (fires remotes; own/authorized games only).") end
        footer.Text=string.format("%d/%d shown | Critical signals: %d | Confirmed backdoors: %d",shown,matched,stats.criticals,stats.backdoors)
    elseif filterMode=="Diff" then
        local res=compareSnapshot()
        if not res then showEmpty("No reference captured or imported. Open Baseline to capture or import.") footer.Text="A reference snapshot is required."
        else
            local titles={added="Added / increased",removed="Removed / decreased",coverageChanged="Source visibility changed"}
            for _,it in ipairs(res.rows) do
                local hay=string.lower(it.path.." "..it.class.." "..it.change.." "..it.kind)
                if q=="" or string.find(hay,q,1,true) then
                    matched+=1
                    if shown<LIMIT then
                        shown+=1
                        local det=string.format("Reference: %d | Current: %d | %s",it.previousCount,it.currentCount,it.change=="coverageChanged" and "Source availability differs." or "Inventory difference; requires review.")
                        addRow(shown,titles[it.change].." | "..it.class,it.path,det,Color3.fromRGB(157,207,240))
                    end
                end
            end
            if matched==0 then showEmpty(q~="" and "No differences match this filter." or "No path/count or source-coverage differences in visible inventory.") end
            footer.Text=string.format("%d/%d shown | +%d instances | -%d instances | %d coverage differences%s",shown,matched,res.addedInstances,res.removedInstances,#res.coverageChanged,res.differentPlace and " | Different place!" or "")
        end
    else
        local sel={}
        for _,r in pairs(records) do
            local vis=filterMode=="All" or (filterMode=="Remotes" and r.kind=="remote") or (filterMode=="Findings" and #r.findings>0) or (filterMode=="Scripts" and r.kind=="script") or (filterMode=="Unassessed" and r.kind=="script" and r.sourceStatus~="readable" and r.sourceStatus~="truncated")
            if vis then
                local keep=q==""
                if not keep then
                    local w={r.path,r.class,r.sourceStatus or ""} for _,f in ipairs(r.findings) do w[#w+1]=f.id w[#w+1]=f.severity end
                    keep=string.find(string.lower(table.concat(w," ")),q,1,true)~=nil
                end
                if keep then sel[#sel+1]=r end
            end
        end
        table.sort(sel,function(a,b) if #a.findings~=#b.findings then return #a.findings>#b.findings end if a.path~=b.path then return a.path<b.path end return a.class<b.class end)
        matched=#sel
        for i=1,math.min(LIMIT,matched) do
            local r=sel[i] local det=displaySource(r.sourceStatus or "unknown")
            if r.kind=="remote" then det=r.class.." | Visible endpoint; server handler not assessed."
            else det=det..string.format(" | Returned %d bytes | Analyzed %d bytes | %d matches",r.sourceBytes or 0,r.analyzedBytes or 0,#r.findings) end
            if #r.findings>0 then local f=r.findings[1] det=string.format("%s | %s | line %d | %s (+%d more)",string.upper(f.severity),f.id,f.line or 0,f.reason,#r.findings-1) end
            local unc=r.kind=="script" and r.sourceStatus~="readable"
            local tone=nil
            for _,f in ipairs(r.findings) do if f.severity=="critical" then tone=Color3.fromRGB(255,120,120) break end end
            if not tone and unc then tone=Color3.fromRGB(236,196,131) end
            addRow(i,r.class.." | "..r.name,r.path,det,tone) shown=i
        end
        if matched==0 then
            local em="No matching items for this filter."
            if filterMode=="Findings" and stats.signals==0 then em=stats.readable==0 and "No source with visible code was available. Backdoor status: UNKNOWN." or "No lexical matches in the assessed source." end
            showEmpty(em)
        end
        footer.Text=string.format("%d/%d shown | Paths at last inspection.",shown,matched)
    end
end

local refreshPending=false
local function scheduleRender()
    if refreshPending or closed or busy then return end
    refreshPending=true
    task.delay(0.8,function() refreshPending=false render(false) end)
end
local function inspectSafe(obj)
    local ok,res=pcall(inspect,obj)
    if ok then if res or records[obj] then records[obj]=res statsDirty=true inventoryRevision+=1 end return res end
    stats.errors+=1 return nil
end
local function disconnectAll()
    for _,c in ipairs(connections) do c:Disconnect() end
    table.clear(connections) running=false
end
local function noteChange(act,obj,prior,rec)
    if busy or closed then return nil end
    local op,pb
    if obj:IsDescendantOf(game) then op=pathOf(obj) pb="at_event"
    elseif rec and rec.path then op=rec.path pb="last_inspection"
    elseif type(prior)=="table" and prior.path then op=prior.path pb="at_addition"
    else pb="unavailable" end
    local en={event=act,secondsSinceWatch=roundMs(math.max(0,os.clock()-watchStarted)),class=obj.ClassName,name=obj.Name,path=op,pathBasis=pb,pathUnavailable=op==nil,sourceStatus=rec and rec.sourceStatus or nil}
    return observe(behavior,en,prior)
end
local function watch()
    if running or closed then return end
    running=true
    connections[#connections+1]=game.DescendantAdded:Connect(function(obj)
        if closed or excluded(obj) or not obj:IsDescendantOf(game) then return end
        if knownObjects[obj] then return end
        stats.objects+=1
        local rec=inspectSafe(obj)
        knownObjects[obj]=noteChange("added",obj,nil,rec) or true
        scheduleRender()
    end)
    connections[#connections+1]=game.DescendantRemoving:Connect(function(obj)
        if closed or excluded(obj) then return end
        local prior=knownObjects[obj] if not prior then return end
        noteChange("removed",obj,prior,records[obj])
        knownObjects[obj]=nil
        stats.objects=math.max(0,stats.objects-1)
        if records[obj] then records[obj]=nil statsDirty=true inventoryRevision+=1 end
        scheduleRender()
    end)
end
local function addSignatureFinding(f)
    local key="__sig_"..f.id.."_"..(f.path or "unknown")
    if records[key] then return end
    records[key]={name=f.id,path=f.path or "<unknown>",class="SIGNATURE",kind="script",sourceStatus="readable",sourceBytes=0,analyzedBytes=0,findings={{id=f.id,severity=f.severity,line=0,reason=f.reason}},isSignature=true}
    statsDirty=true inventoryRevision+=1
end

local function scan()
    if busy or closed then return end
    busy=true disconnectAll()
    records={} knownObjects={} statsDirty=true inventoryRevision+=1 lastRenderedKey=nil
    stats.objects,stats.errors=0,0
    watch()
    local ok,desc=pcall(function() return game:GetDescendants() end)
    if not ok then busy=false disconnectAll() warn("[BloxSentinel] Unable to enumerate descendants") return end
    for i,obj in ipairs(desc) do
        if closed then busy=false return end
        if not excluded(obj) and obj:IsDescendantOf(game) then
            if not knownObjects[obj] then knownObjects[obj]=true stats.objects+=1 end
            inspectSafe(obj)
        end
        if i%300==0 then if status then status.Text="Scanning "..i.." / "..#desc end task.wait() end
    end
    if status then status.Text="Running signature checks..." end
    local okSig,sig=pcall(checkBackdoorSignatures)
    if okSig and sig then for _,f in ipairs(sig) do addSignatureFinding(f) end end
    busy=false behavior=newBehavior() watchStarted=os.clock() watch() render(true)
end

local function runProbe()
    if probing or closed or busy then return end
    probing=true disconnectAll()
    if status then status.Text="Starting behavioral probe..." end
    task.spawn(function()
        local ok,findings,diag=pcall(probeRemotes)
        probing=false
        if ok and findings then
            local added=0
            for _,f in ipairs(findings) do
                local key="__probe_"..(f.path or "unknown")
                if not records[key] then
                    records[key]={name="BACKDOOR",path=f.path or "<unknown>",class="BACKDOOR",kind="backdoor",sourceStatus="readable",sourceBytes=0,analyzedBytes=0,findings={{id=f.id,severity=f.severity,line=0,reason=f.reason}},note=f.reason,isProbe=true}
                    statsDirty=true stats.backdoors+=1 inventoryRevision+=1 added+=1
                end
            end
            probeDiagnostics=diag
            if diag then
                lastProbeSummary=string.format("Probe: %d remotes, %d payloads sent, %d tracked, %d seen, %d confirmed | %d added",diag.totalRemotes,diag.sentPayloads,diag.markersTracked,diag.markersSeenCount,diag.markersFound,added)
            else lastProbeSummary=string.format("Probe: %d backdoor bulundu.",added) end
            if status then status.Text="Probe tamamlandi. "..lastProbeSummary end
            if added>0 then filterMode="Backdoors" end
        else
            lastProbeSummary="Probe error: "..tostring(findings)
            if status then status.Text=lastProbeSummary end
        end
        watch() render(true)
    end)
end

function Sentinel.Report()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    if probing then return nil,"Probe in progress" end
    refreshRecords()
    local ok,res=pcall(makeReport)
    if not ok then return nil,tostring(res) end
    lastReport=res return res
end
function Sentinel.CaptureBaseline()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    refreshRecords()
    local map=snapshot() local paths,inst=0,0
    for _,r in pairs(map) do paths+=1 inst+=r.count end
    if paths>BASELINE_MAX_ROWS then return nil,"Too many paths for a reference." end
    baseline=map baselineMeta={capturedAtUTC=os.date("!%Y-%m-%dT%H:%M:%SZ"),placeId=game.PlaceId,gameId=game.GameId,rows=paths,instances=inst} baselineRevision+=1 return true
end
function Sentinel.ExportBaseline()
    if closed then return nil,"Scanner closed" end
    if not baseline then return nil,"Capture or import a reference first." end
    local ok,val=pcall(function() return HttpService:JSONEncode({format=BASELINE_FORMAT,version=VERSION,placeId=baselineMeta.placeId,gameId=baselineMeta.gameId,capturedAtUTC=baselineMeta.capturedAtUTC,rows=sortedSnapshot(baseline)}) end)
    if not ok or type(val)~="string" then return nil,"Reference export failed." end
    if #val>BASELINE_MAX_BYTES then return nil,"Reference JSON is too large to export." end
    return val
end
function Sentinel.ImportBaseline(raw)
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    if type(raw)~="string" or #raw==0 or #raw>BASELINE_MAX_BYTES then return nil,"Reference JSON is empty or too large." end
    local ok,val=pcall(function() return HttpService:JSONDecode(raw) end)
    if not ok then return nil,"Reference JSON could not be decoded." end
    local map,meta=validateReference(val)
    if not map then return nil,meta end
    baseline=map baselineMeta=meta baselineRevision+=1 return true
end
function Sentinel.ClearBaseline() baseline=nil baselineMeta=nil baselineRevision+=1 end
function Sentinel.Rescan() task.spawn(scan) end
function Sentinel.RunProbe() runProbe() end
function Sentinel.Close()
    closed=true disconnectAll()
    if gui then gui:Destroy() end
    table.clear(records) table.clear(knownObjects)
    behavior=newBehavior() Sentinel.ClearBaseline()
end
function Sentinel.Diagnostics()
    if closed then return nil,"Scanner closed" end
    if busy then return nil,"Wait for scan to finish" end
    recount()
    return HttpService:JSONEncode({version=VERSION,counts=table.clone(stats),ruleTest=ruleTest,behaviorTest=behaviorTest,serverCoverage="unavailable",observations=observationRows(behavior,40),baselineSummary=referenceSummary(compareSnapshot()),referenceTest=referenceTest,probeDiagnostics=probeDiagnostics,probeResults=(function() local r={} for rem in pairs(probeResults) do r[#r+1]=pathOf(rem) end return r end)(),objectChanges={counts=table.clone(behavior.counts),recent=table.clone(behavior.recent),limit=behavior.recentLimit}})
end
function Sentinel.GetLastReport() return lastReport end

local playerGui=player:WaitForChild("PlayerGui",10)
if playerGui then
    gui=create("ScreenGui",playerGui,{Name="BloxSentinelClient",ResetOnSpawn=false,DisplayOrder=100,IgnoreGuiInset=false})
    local panel=create("Frame",gui,{AnchorPoint=Vector2.new(0.5,0.5),Position=UDim2.fromScale(0.5,0.5),Size=UDim2.fromScale(0.90,0.88),BackgroundColor3=Color3.fromRGB(14,21,34)})
    corner(panel,12) create("UISizeConstraint",panel,{MaxSize=Vector2.new(920,740)})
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
    local tabButtons={} local widths={0.14,0.11,0.12,0.11,0.10,0.14,0.08,0.10} local off=0
    for i,name in ipairs(filters) do
        local mode=name local tab=button(tabs,name,off,widths[i]) tab.TextSize=11 tabButtons[name]=tab
        if mode==filterMode then tab.BackgroundColor3=Color3.fromRGB(22,111,121) end
        tab.Activated:Connect(function()
            filterMode=mode if mode=="Diff" and not busy then refreshRecords() end
            for k,v in pairs(tabButtons) do v.BackgroundColor3=k==mode and Color3.fromRGB(22,111,121) or Color3.fromRGB(39,55,77) end
            if list then list.CanvasPosition=Vector2.new(0,0) end render(true)
        end)
        off+=widths[i]
    end
    search=create("TextBox",panel,{Position=UDim2.fromOffset(16,149),Size=UDim2.new(1,-32,0,30),PlaceholderText="Search path, name, class, category or rule...",Text="",ClearTextOnFocus=false,BackgroundColor3=Color3.fromRGB(29,41,59),TextColor3=Color3.fromRGB(235,242,255),PlaceholderColor3=Color3.fromRGB(156,170,191),Font=Enum.Font.Gotham,TextSize=13}) corner(search,6)
    status=label(panel,{Text="Preparing scan...",Position=UDim2.fromOffset(16,185),Size=UDim2.new(1,-32,0,66),TextSize=11,TextWrapped=true,TextColor3=Color3.fromRGB(151,199,240)})
    footer=label(panel,{Text="Waiting for scan.",Position=UDim2.new(0,16,1,-33),Size=UDim2.new(1,-32,0,26),TextSize=10,TextColor3=Color3.fromRGB(150,167,192),TextWrapped=true})
    list=create("ScrollingFrame",panel,{Position=UDim2.fromOffset(16,255),Size=UDim2.new(1,-32,1,-294),BackgroundTransparency=1,BorderSizePixel=0,CanvasSize=UDim2.fromOffset(0,0),AutomaticCanvasSize=Enum.AutomaticSize.Y,ScrollBarThickness=5})
    create("UIListLayout",list,{Padding=UDim.new(0,6),SortOrder=Enum.SortOrder.LayoutOrder})
