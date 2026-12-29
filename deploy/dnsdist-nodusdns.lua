-- nodusDNS: blocking rules for dnsdist.
-- Copy to /etc/dnsdist/nodusdns.lua and in dnsdist.conf put:
--   ndDataDir = "/var/lib/nodusdns/"   (optional, this is the default)
--   dofile("/etc/dnsdist/nodusdns.lua")
-- The CDB files are written by the app; dnsdist reloads them by itself when they change.

local dir = ndDataDir or "/var/lib/nodusdns/"
local ndLogger = newRemoteLogger(ndLoggerAddr or "127.0.0.1:6000")
local ndAllow = newCDBKVStore(dir .. "allow.cdb", 30)
local ndBlock = newCDBKVStore(dir .. "block.cdb", 30)
local ndHard = newCDBKVStore(dir .. "hard.cdb", 30)            -- personal blocks and services
local ndListAllow = newCDBKVStore(dir .. "list_allow.cdb", 30) -- exceptions (@@) of the lists
local ndNX = newCDBKVStore(dir .. "nx.cdb", 30)
local ndRecords = newCDBKVStore(dir .. "records.cdb", 30)
local ndSafe = newCDBKVStore(dir .. "safe.cdb", 30) -- safe search (same format)
-- domains that may answer with home IPs (anti-rebinding)
local ndPrivate = newCDBKVStore(dir .. "private.cdb", 30)   -- local zones, forwards, single names
local ndRebindOK = newCDBKVStore(dir .. "rebind_ok.cdb", 30) -- exceptions chosen by the user
-- plugin rules (Settings › Plugins), rewritten by the app at most every minute
local ndPBlock = newCDBKVStore(dir .. "plugin_block.cdb", 30)
local ndPAllow = newCDBKVStore(dir .. "plugin_allow.cdb", 30)

-- options (Settings page), read at the start and every 5 s from the block_mode file:
-- first line the mode, then key=value lines
ndMode = "zero"
ndCname = true  -- blocks the trackers hidden behind an alias (CNAME)
ndRebind = true -- drops public answers pointing to home IPs
local ndPage4, ndPage6 = nil, nil -- ndMode = "page": the nodusDNS addresses
local ndPause = 0 -- network blocking paused until this time (Unix seconds)
local ndQueryLog = false -- the query log plugin is on: the answers go to the app too
local function ndLoadOptions()
  -- the file exists only while the plugin is on
  local ql = io.open(dir .. "query_log_on", "r")
  ndQueryLog = ql ~= nil
  if ql then ql:close() end
  local f = io.open(dir .. "block_mode", "r")
  if f then
    local m = f:read("*l")
    if m == "zero" or m == "nxdomain" or m == "page" then ndMode = m end
    local pause, p4, p6 = 0, nil, nil
    for line in f:lines() do
      local k, v = line:match("^(%w+)=(%w+)$")
      if k == "cname" then ndCname = (v == "1") end
      if k == "rebind" then ndRebind = (v == "1") end
      if k == "pause" then pause = tonumber(v) or 0 end
      p4 = line:match("^ip4=([%d%.]+)$") or p4
      p6 = line:match("^ip6=([%x:]+)$") or p6
    end
    ndPause, ndPage4, ndPage6 = pause, p4, p6
    f:close()
  end
end
ndLoadOptions()
local ndLast = 0
addMaintenanceCallback(function()
  local now = os.time()
  if now - ndLast < 5 then return end
  ndLast = now
  ndLoadOptions()
end)

-- networks to answer (Settings › Security): acl.txt, one network per line,
-- reread every 5 s and applied without restart. Without the file setACL of
-- dnsdist.conf applies. An empty file or one with odd lines changes nothing.
--
-- With the line "# encrypted-open=1" DoT, DoH, DoQ and DoH3 answer everyone:
-- the dnsdist ACL applies to every protocol, so it is opened and the network
-- check is done by ndGate, the first rule. Classic DNS stays closed.
-- With "# encrypted-devices=1" only devices with an ID get in from outside.
setProxyProtocolApplyACLToProxiedClients(true)
local ndACLText = nil
local ndNets = newNMG()
local ndHaveNets = false
local ndOpen = false
local ndDevOpen = false
local ndQPS = 50          -- queries per second per external address
local ndIDQPS = 200       -- queries per second per device with ID, from outside (0 = off)
local ndApplyLimit = nil  -- defined below, with the rules
local function ndLoadACL()
  local f = io.open(dir .. "acl.txt", "r")
  if not f then return end
  local txt = f:read("*a")
  f:close()
  if txt == ndACLText then return end
  ndACLText = txt
  local nets = {}
  for line in txt:gmatch("[^\n]+") do
    if not line:match("^%s*#") and line:match("%S") then
      local n = line:match("^%s*([%x%.:]+/%d+)%s*$")
      if not n or n:match("^0%.0%.0%.0/0$") or n:match("^::/0$") then
        warnlog("nodusDNS: acl.txt, invalid line: " .. line)
        return
      end
      table.insert(nets, n)
    end
  end
  if #nets == 0 then return end
  -- first close, then change the list, then (if needed) open
  setACL(nets)
  ndHaveNets = true
  ndNets:clear()
  for _, n in ipairs(nets) do ndNets:addMask(n) end
  ndOpen = txt:find("\n# encrypted-open=1\n", 1, true) ~= nil
  ndIDQPS = tonumber(txt:match("\n# id%-limit=(%d+)\n") or 200)
  local q = tonumber(txt:match("\n# encrypted%-limit=(%d+)\n") or 50)
  if q > 0 and q ~= ndQPS then
    ndQPS = q
    if ndApplyLimit then ndApplyLimit() end
  end
  -- proxies that send the real address of the requester (PROXY protocol): from them
  -- only queries with the header are accepted, and all the rules below
  -- apply to the real address
  local proxies = {}
  for n in txt:gmatch("\n# proxy=([%x%.:]+/%d+)") do table.insert(proxies, n) end
  setProxyProtocolACL(proxies)
  ndDevOpen = txt:find("\n# encrypted-devices=1\n", 1, true) ~= nil
  if ndOpen or ndDevOpen then setACL({"0.0.0.0/0", "::/0"}) end
  infolog("nodusDNS: ACL updated, " .. #nets .. " networks" .. (ndOpen and ", encrypted DNS open to everyone" or "")
    .. (ndDevOpen and ", encrypted DNS open to devices with an ID" or ""))
end
ndLoadACL()
local ndACLLast = 0
addMaintenanceCallback(function()
  local now = os.time()
  if now - ndACLLast < 5 then return end
  ndACLLast = now
  ndLoadACL()
end)

-- ---- devices, labels and profiles ----
-- devices.txt, reread every 5 s:
--   v <net> <1|0>                      network of a label: does it see the internal values?
--   p <id> base=1 safe=0 time=0        profile; time: 0 nothing, 1 scheduled services, 2 everything
--   f <id>                             has allowed services (<id>-permit.cdb)
--   z <id> <time>                      profile paused until that time (Unix seconds)
--   d <id> <ident> <1|0|-> <profile>   device; "-" = the view is decided by the network
--   n <net> <id>                       address of a device
--   r <file>                           more "n" lines, in memory: devices chosen by MAC
local ndExtZones = newCDBKVStore(dir .. "extzones.cdb", 30) -- local zones
local ndExt = newCDBKVStore(dir .. "ext.cdb", 30)           -- what whoever is not at home sees
local ndSafeP = newCDBKVStore(dir .. "safe_profile.cdb", 30)
local ndIdent, ndIP, ndDevNets, ndProf = {}, {}, {}, {}
local ndHaveDev = false
local ndOuter = newNMG() -- networks that see the external values (the most precise wins)
local ndProfKVS = {} -- opened only once per profile
local ndDevText = nil

local function ndLoadDevices()
  local f = io.open(dir .. "devices.txt", "r")
  if not f then return end
  local txt = f:read("*a")
  f:close()
  local run = txt:match("\nr (/[^\n]+)")
  local g = run and io.open(run, "r")
  if g then
    txt = txt .. "\n" .. g:read("*a")
    g:close()
  end
  if txt == ndDevText then return end
  ndDevText = txt
  local ident, ips, nets, prof, views, byid, n = {}, {}, {}, {}, {}, {}, 0
  for line in txt:gmatch("[^\n]+") do
    local net, v = line:match("^v ([%x%.:]+/%d+) ([01])$")
    if net then table.insert(views, {net, v == "1"}) end
    local id, base, safe, time = line:match("^p (%d+) base=([01]) safe=([01]) time=([012])$")
    if id then
      if not ndProfKVS[id] then
        local p = dir .. "profiles/" .. id
        ndProfKVS[id] = {block=newCDBKVStore(p .. "-block.cdb", 10), timed=newCDBKVStore(p .. "-timed.cdb", 10),
          allow=newCDBKVStore(p .. "-allow.cdb", 10)}
      end
      prof[id] = {kvs=ndProfKVS[id], base=(base == "1"), safe=(safe == "1"), time=tonumber(time)}
    end
    -- opened only if needed: dnsdist refuses a file that does not exist
    local fid = line:match("^f (%d+)$")
    if fid and prof[fid] then
      local k = ndProfKVS[fid]
      k.permit = k.permit or newCDBKVStore(dir .. "profiles/" .. fid .. "-permit.cdb", 10)
      prof[fid].permit = k.permit
    end
    local zid, till = line:match("^z (%d+) (%d+)$")
    if zid and prof[zid] then prof[zid].pause = tonumber(till) end
    local did, name, view, pid = line:match("^d (%d+) ([%w%-]+) ([01%-]) (%d+)$")
    if did then
      local d = {id=did, prof=prof[pid]}
      if view ~= "-" then d.inside = (view == "1") end
      ident[name], byid[did], n = d, d, n + 1
    end
    local dnet, owner = line:match("^n ([%x%.:]+/%d+) (%d+)$")
    if dnet and byid[owner] then
      local host = dnet:match("^([%d%.]+)/32$") or dnet:match("^([%x:]+)/128$")
      if host then
        ips[newCA(host):toString()] = byid[owner]
      else
        local g = newNMG()
        g:addMask(dnet)
        table.insert(nets, {g, byid[owner], tonumber(dnet:match("/(%d+)$"))})
      end
    end
  end
  table.sort(nets, function(x, y) return x[3] > y[3] end) -- the most precise network wins
  ndIdent, ndIP, ndDevNets, ndProf, ndHaveDev = ident, ips, nets, prof, n > 0
  ndOuter:clear()
  for _, x in ipairs(views) do ndOuter:addMask((x[2] and "!" or "") .. x[1]) end
  infolog("nodusDNS: " .. n .. " devices, " .. #views .. " labelled networks")
end
local ndDevErr = nil
local function ndTryDevices()
  local ok, err = pcall(ndLoadDevices)
  if not ok and tostring(err) ~= ndDevErr then
    ndDevErr = tostring(err)
    errlog("nodusDNS: devices.txt: " .. ndDevErr)
  end
end
ndTryDevices()
local ndDevLast = 0
addMaintenanceCallback(function()
  local now = os.time()
  if now - ndDevLast < 5 then return end
  ndDevLast = now
  ndTryDevices()
end)

local ndCrypt = {["DNS over TLS"]=true, ["DNS over HTTPS"]=true, ["DNS over QUIC"]=true, ["DNS over HTTP/3"]=true,
  DoT=true, DoH=true, DoQ=true, DoH3=true}
local ndHTTP = {["DNS over HTTPS"]=true, ["DNS over HTTP/3"]=true, DoH=true, DoH3=true}

local function ndFirstLabel(host)
  local l = host and host:match("^([%w%-]+)%.")
  return l and ndIdent[l:lower()]
end

-- the device: first the ID (DoH path, then server name), then the address.
-- Second value: true if recognised by the ID, the only thing that authorises from outside.
local function ndDevice(dq)
  if not ndHaveDev then return nil, false end
  local proto = dq:getProtocol()
  if ndCrypt[proto] then
    if ndHTTP[proto] then
      local id = (dq:getHTTPPath() or ""):match("^/dns%-query/([%w%-]+)")
      local d = id and ndIdent[id:lower()] or ndFirstLabel(dq:getHTTPHost())
      if d then return d, true end
    end
    local d = ndFirstLabel(dq:getServerNameIndication())
    if d then return d, true end
  end
  local d = ndIP[dq.remoteaddr:toString()]
  if d then return d, false end
  for _, x in ipairs(ndDevNets) do
    if x[1]:match(dq.remoteaddr) then return x[2], false end
  end
  return nil, false
end

-- ---- automatic blocking of abusers (Settings › Security) ----
-- abuse.txt, reread every 5 s: thresholds (per second, average over 10 s), duration in
-- seconds and "never=" lines with the networks not to block. The counting is done by dnsdist
-- (dynamic blocks). Two steps, because on 53 over UDP the sender can be
-- spoofed and someone could get another one blocked:
--   1) over UDP the answer is "retry over TCP" (dnsdist Truncate action);
--   2) over TCP and encrypted DNS, where the address is real, queries are refused, but only if
--      the queries arrived from there are enough by themselves to exceed a threshold.
-- Whoever uses a device with an ID has their own, higher thresholds (id_queries,
-- id_nxdomain, id_servfail), counted here in Lua only on their queries: whoever
-- exceeds them is rejected for the same duration. The address is blocked, not
-- the ID, so the real device keeps working from another network.
local ndRun = ndRunDir or "/run/nodusdns-dnsdist/"
local ndWindow = 10
local ndAbText, ndAbGroup, ndAbMin, ndAbFreeFile = nil, nil, 0, nil
local ndAbNow, ndAbPrev, ndAbCount, ndAbTurn = {}, {}, 0, 0 -- queries with a real address
local ndAbBad = {}                    -- step 2: address -> expiry
local ndAbFreed, ndAbSpare = {}, {}   -- unblocks already done; excluded for a short time
local ndAbOut = nil
local ndAbNever = newNMG()            -- "never=" lines: no counting for the IDs
local ndAbID = {q=0, nx=0, sf=0}      -- thresholds for the IDs (per second); all 0 = IDs exempt
local ndAbIDOn = false
local ndAbIDNow, ndAbIDCount = {}, 0  -- address -> {q, nx, sf} in the window
local ndAbIDBad = {}                  -- address -> {t=expiry, r=reason}
local ndAbSecs = 600
local ndAbSeen = {}                   -- dynamic blocks already written to the log
-- second level: the same address rejected several times in 24 hours
local ndAbRepeat, ndAbLongSecs, ndAbCs = 2, 86400, false
local ndAbForIDs = false -- "Apply also to whoever uses an ID": applies to the CrowdSec bans too
local ndAbHits, ndAbHitsN, ndAbHitsClean = {}, 0, 0 -- address -> times of the rejections

-- counts a rejection and tells how many in 24 hours, this one included
local function ndAbStrike(k, now)
  local keep = {}
  for _, t in ipairs(ndAbHits[k] or {}) do
    if now - t < 86400 then table.insert(keep, t) end
  end
  if not ndAbHits[k] then
    if ndAbHitsN >= 50000 then return 1 end
    ndAbHitsN = ndAbHitsN + 1
  end
  table.insert(keep, now)
  while #keep > 20 do table.remove(keep, 1) end
  ndAbHits[k] = keep
  return #keep
end

-- log line for every block, to read with journalctl -u dnsdist (or by
-- CrowdSec): slowed = over UDP the client is asked to retry over TCP (the address
-- might be spoofed), rejected = real address, queries refused.
-- Only the rejections count for the second level: from block no. ndAbRepeat in
-- 24 hours (repeat=1), with CrowdSec off nodusDNS blocks by itself for
-- ndAbLongSecs; with CrowdSec on (crowdsec=1) the ban is given by CrowdSec.
local function ndAbLog(k, reason, secs, act)
  local now, n, rep = os.time(), #(ndAbHits[k] or {}), false
  if act == "rejected" then
    n = ndAbStrike(k, now)
    rep = ndAbRepeat > 0 and n >= ndAbRepeat
    if rep and not ndAbCs then
      secs = ndAbLongSecs
      local a, m = k:match("^(.*)/(%d+)$")
      addDynamicBlock(a, "repeat", DNSAction.Truncate, secs, tonumber(m))
      ndAbBad[k] = now + secs
      if ndAbIDBad[k] then ndAbIDBad[k] = {t=now + secs, r="repeat"} end
    end
  end
  infolog("nodusdns: dns blocked ip=" .. k:match("^(.*)/%d+$") .. " network=" .. k .. " reason=" .. reason
    .. " duration=" .. secs .. " action=" .. act .. " count=" .. n .. " repeat=" .. (rep and "1" or "0")
    .. " crowdsec=" .. (ndAbCs and "1" or "0"))
end

-- as dnsdist groups them: whole IPv4, IPv6 per /64
local function ndAbKey(ca)
  if ca:isIPv4() then return ca:toString() .. "/32" end
  local c = newCA(ca:toString())
  c:truncate(64)
  return c:toString() .. "/64"
end

-- true = to reject; meanwhile it counts
local function ndAbuse(dq)
  if dq:getProtocol():sub(-3) == "UDP" then return false end
  local k = ndAbKey(dq.remoteaddr)
  local n = ndAbNow[k]
  if n then
    ndAbNow[k] = n + 1
  elseif ndAbCount < 50000 then
    ndAbCount, ndAbNow[k] = ndAbCount + 1, 1
  end
  local t = ndAbBad[k]
  return t ~= nil and t > os.time()
end

-- the same for whoever uses an ID: true = to reject. The counted queries
-- get the ndI tag, so the answers are counted too.
local function ndAbuseID(dq)
  if ndAbNever:match(dq.remoteaddr) then return false end
  local k = ndAbKey(dq.remoteaddr)
  local b = ndAbIDBad[k]
  if b and b.t > os.time() then return true end
  local c = ndAbIDNow[k]
  if not c then
    if ndAbIDCount >= 50000 then return false end
    c = {q=0, nx=0, sf=0}
    ndAbIDNow[k], ndAbIDCount = c, ndAbIDCount + 1
  end
  c.q = c.q + 1
  dq:setTag("ndI", k)
  return false
end

for rc, field in pairs({[DNSRCode.NXDOMAIN]="nx", [DNSRCode.SERVFAIL]="sf"}) do
  local act = LuaResponseAction(function(dr)
    local c = ndAbIDNow[dr:getTag("ndI") or ""]
    if c then c[field] = c[field] + 1 end
    return DNSResponseAction.None, ""
  end)
  addResponseAction(AndRule({TagRule("ndI"), RCodeRule(rc)}), act)
  addCacheHitResponseAction(AndRule({TagRule("ndI"), RCodeRule(rc)}), act)
end

-- at the end of the window: whoever exceeded an ID threshold is rejected
local function ndAbIDTurn(now)
  for k, c in pairs(ndAbIDNow) do
    local r = nil
    if ndAbID.q > 0 and c.q >= ndAbID.q * ndWindow then r = "id-queries"
    elseif ndAbID.nx > 0 and c.nx >= ndAbID.nx * ndWindow then r = "id-nxdomain"
    elseif ndAbID.sf > 0 and c.sf >= ndAbID.sf * ndWindow then r = "id-servfail" end
    if r and not ndAbIDBad[k] then
      ndAbIDBad[k] = {t=now + ndAbSecs, r=r}
      ndAbLog(k, r, ndAbSecs, "rejected")
    end
  end
  ndAbIDNow, ndAbIDCount = {}, 0
  for k, b in pairs(ndAbIDBad) do if b.t <= now then ndAbIDBad[k] = nil end end
end

local function ndAbLoad()
  local f = io.open(dir .. "abuse.txt", "r")
  if not f then return end
  local txt = f:read("*a")
  f:close()
  if txt == ndAbText then return end
  ndAbText = txt
  local function num(k) return tonumber(txt:match("\n" .. k .. "=(%d+)\n") or 0) end
  ndAbCs = num("crowdsec") == 1
  ndAbForIDs = num("per_id") == 1
  if num("on") ~= 1 then
    if ndAbGroup then
      clearDynBlocks()
      infolog("nodusDNS: automatic blocking off")
    end
    ndAbGroup, ndAbNow, ndAbPrev, ndAbCount, ndAbBad = nil, {}, {}, 0, {}
    ndAbIDNow, ndAbIDCount, ndAbIDBad, ndAbSeen = {}, 0, {}, {}
    ndAbHits, ndAbHitsN = {}, 0
    return
  end
  local secs = math.max(num("duration"), 60)
  ndAbSecs = secs
  ndAbRepeat, ndAbLongSecs = num("repeat"), math.max(num("long"), 3600)
  ndAbID = {q=num("id_queries"), nx=num("id_nxdomain"), sf=num("id_servfail")}
  ndAbIDOn = ndAbID.q + ndAbID.nx + ndAbID.sf > 0
  if not ndAbIDOn then ndAbIDNow, ndAbIDCount, ndAbIDBad = {}, 0, {} end
  local g = dynBlockRulesGroup()
  g:setQuiet(true) -- the lines are written by ndAbLog, one per block, with the real action
  g:setMasks(32, 64, 0)
  local low = nil
  local function rule(n, set)
    if n > 0 then
      set(n)
      low = math.min(low or n, n)
    end
  end
  rule(num("queries"), function(n) g:setQueryRate(n, ndWindow, "queries", secs, DNSAction.Truncate) end)
  rule(num("nxdomain"), function(n) g:setRCodeRate(DNSRCode.NXDOMAIN, n, ndWindow, "nxdomain", secs, DNSAction.Truncate) end)
  rule(num("servfail"), function(n) g:setRCodeRate(DNSRCode.SERVFAIL, n, ndWindow, "servfail", secs, DNSAction.Truncate) end)
  local never = {}
  for n in txt:gmatch("\nnever=([%x%.:]+/%d+)") do table.insert(never, n) end
  g:excludeRange(never)
  ndAbNever:clear()
  for _, n in ipairs(never) do ndAbNever:addMask(n) end
  ndAbFreeFile = txt:match("\nunblock=(/[^\n]+)")
  -- whoever has just entered the networks not to block is freed at once: the
  -- other blocks start again by themselves if the abuse goes on
  clearDynBlocks()
  ndAbGroup, ndAbMin, ndAbBad = g, (low or 0) * ndWindow, {}
  infolog("nodusDNS: automatic blocking on, " .. #never .. " networks excluded")
end

-- removes a single block (dnsdist can only remove them all together) and for 30
-- seconds does not put it back, so the queries already counted do not weigh
local function ndAbFree(net, now)
  local keep = {}
  for k, b in pairs(getDynamicBlocks()) do
    local left = b["until"].tv_sec - now
    if k ~= net and left > 0 then table.insert(keep, {k, b.reason, left}) end
  end
  ndAbGroup:excludeRange(net)
  ndAbSpare[net] = now + 30
  clearDynBlocks()
  for _, x in ipairs(keep) do
    local a, m = x[1]:match("^(.*)/(%d+)$")
    addDynamicBlock(a, x[2], DNSAction.Truncate, x[3], tonumber(m))
  end
  ndAbBad[net], ndAbNow[net], ndAbPrev[net] = nil, nil, nil
  ndAbIDBad[net], ndAbIDNow[net], ndAbSeen[net] = nil, nil, nil
  if ndAbHits[net] then ndAbHits[net], ndAbHitsN = nil, ndAbHitsN - 1 end
end

local function ndAbWork(now)
  if now % 5 == 0 or not ndAbText then ndAbLoad() end
  local out = {}
  if ndAbGroup then
    local f = ndAbFreeFile and io.open(ndAbFreeFile, "r")
    if f then
      for l in f:lines() do
        local net, at = l:match("^([%x%.:]+/%d+) (%d+)$")
        if net and now - tonumber(at) < 60 and not ndAbFreed[l] then
          ndAbFreed[l] = now
          ndAbFree(net, now)
        end
      end
      f:close()
    end
    for l, t in pairs(ndAbFreed) do if now - t > 120 then ndAbFreed[l] = nil end end
    for n, t in pairs(ndAbSpare) do
      if now > t then
        ndAbSpare[n] = nil
        ndAbGroup:removeRange(n)
      end
    end
    ndAbGroup:apply()
    local seen = {}
    for k, b in pairs(getDynamicBlocks()) do
      local t = b["until"].tv_sec
      if t > now then
        if (ndAbNow[k] or 0) + (ndAbPrev[k] or 0) >= ndAbMin then ndAbBad[k] = t end
        if ndAbBad[k] then ndAbBad[k] = t end
        table.insert(out, k .. " " .. t .. " " .. (ndAbBad[k] and "1" or "0") .. " " .. b.reason)
        -- one line for every new block, and one when it goes from slowed to
        -- rejected. New even if the previous one expired and dnsdist put it
        -- back between one round and the next: whoever insists is put back at once,
        -- and without this the 2nd block would not show (nor the repeat).
        local act = ndAbBad[k] and "rejected" or "slowed"
        local p = ndAbSeen[k]
        local fresh = not p or p.t <= now
        if fresh or (p.a ~= act and p.a ~= "rejected") then ndAbLog(k, b.reason, t - now, act) end
        seen[k] = {a = (not fresh and p.a == "rejected") and "rejected" or act, t = t}
      end
    end
    ndAbSeen = seen
    for k, t in pairs(ndAbBad) do if t <= now then ndAbBad[k] = nil end end
    for k, b in pairs(ndAbIDBad) do
      if b.t > now then table.insert(out, k .. " " .. b.t .. " 1 " .. b.r) end
    end
    if now - ndAbTurn >= ndWindow then
      ndAbTurn, ndAbPrev, ndAbNow, ndAbCount = now, ndAbNow, {}, 0
      ndAbIDTurn(now)
    end
    if now - ndAbHitsClean >= 600 then
      ndAbHitsClean = now
      for k, h in pairs(ndAbHits) do
        if now - h[#h] >= 86400 then ndAbHits[k], ndAbHitsN = nil, ndAbHitsN - 1 end
      end
    end
  end
  table.sort(out)
  local txt = table.concat(out, "\n")
  if txt ~= ndAbOut then
    local p = ndRun .. "blocks.txt"
    local f = io.open(p .. ".tmp", "w")
    if f then
      f:write(txt, "\n")
      f:close()
      os.rename(p .. ".tmp", p)
      ndAbOut = txt
    end
  end
end
local ndAbLast, ndAbErr = 0, 0
addMaintenanceCallback(function()
  local now = os.time()
  if now == ndAbLast then return end
  ndAbLast = now
  local ok, err = pcall(ndAbWork, now)
  if not ok and now - ndAbErr > 60 then
    ndAbErr = now
    errlog("nodusDNS: automatic blocking: " .. tostring(err))
  end
end)

local function ndFind(kvs, name)
  return kvs:lookupSuffix(name, 0, false) ~= ""
end

-- what whoever is not at home sees of a local name: nil = it is not a local name
local function ndExternal(qname)
  local n = qname:toStringNoDot():lower()
  local v = ndExt:lookup(n, false)
  if v ~= "" then return v end
  if not ndFind(ndExtZones, qname) then return nil end
  while true do -- wildcard: the first existing ancestor decides
    n = n:match("^[^%.]*%.(.+)$")
    if not n then return "-" end
    v = ndExt:lookup("*." .. n, false)
    if v ~= "" then return v end
    if ndExt:lookup(n, false) ~= "" then return "-" end
  end
end

local function ndTypeIn(v, qtype)
  local list = v:match("T=([^;]+)")
  if not list then return false end
  if list == "*" then return true end
  for t in list:gmatch("[^,]+") do
    if t == "*" or DNSQType[t] == qtype then return true end
  end
  return false
end

-- the profile rule: nil = the rules of the whole network apply
local function ndProfile(p, dq)
  local q = dq.qname
  if ndFind(p.kvs.allow, q) then return "allow" end
  -- paused: no blocking, neither of the profile nor of the network; safe search stays
  local pause = p.pause and os.time() < p.pause
  if pause then dq:setTag("ndP", "1") end
  if not pause then
  if p.time == 2 then return "block" end
  if ndFind(p.kvs.block, q) or (p.time == 1 and ndFind(p.kvs.timed, q)) then return "block" end
  end
  -- allowed service: it wins over the network blocks, not over those of the profile,
  -- the schedules that block everything and safe search
  local permit = p.permit and ndFind(p.permit, q)
  if p.safe and (dq.qtype == DNSQType.A or dq.qtype == DNSQType.AAAA or dq.qtype == 64 or dq.qtype == 65)
    and ndSafeP:lookup(q:toStringNoDot():lower(), false) ~= ""
    and not (p.base and not pause and not permit and ndFind(ndBlock, q) and not ndFind(ndAllow, q)) then return "safe" end
  if not p.base and not pause then return "allow" end
  if permit then return "permit" end
  return nil
end

-- limit per ID: a token bucket per device (burst = 4 seconds of
-- limit), in memory only. Whoever exceeds it from outside gets REFUSED; at most
-- one log line per minute per device (the number, never the ID, which is a
-- credential).
local ndIDBucket, ndIDLogged = {}, {}
local function ndIDTake(dev, dq)
  local now, burst = os.time(), ndIDQPS * 4
  local b = ndIDBucket[dev.id]
  if not b then
    b = {tok=burst, t=now}
    ndIDBucket[dev.id] = b
  end
  if now > b.t then
    b.tok, b.t = math.min(burst, b.tok + (now - b.t) * ndIDQPS), now
  end
  if b.tok >= 1 then
    b.tok = b.tok - 1
    return true
  end
  if now - (ndIDLogged[dev.id] or 0) >= 60 then
    ndIDLogged[dev.id] = now
    -- privacy: only address and limit, never the device or the domain
    infolog("nodusdns: id limit exceeded ip=" .. dq.remoteaddr:toString() .. " limit=" .. ndIDQPS)
  end
  return false
end

-- First rule of all: who can pass, who it is, what it sees. It sets the tags
--   ndD = device id (to count the clients)
--   ndV = nx | ext | block | allow | safe | permit: the answer already decided
--   ndP = blocking paused (of the whole network, or of the profile)
--   ndQ = send the answer to the app (query log plugin on)
local function ndGate(dq)
  local dev, byid = ndDevice(dq)
  if ndAbGroup then
    if byid then
      if ndAbIDOn and ndAbuseID(dq) then return DNSAction.Refused, "" end
    elseif ndAbuse(dq) then
      return DNSAction.Refused, ""
    end
  end
  -- without acl.txt the networks of dnsdist.conf apply (setACL). The check applies
  -- even when closed: it stops the encrypted connections left open from before
  local known = not ndHaveNets or ndNets:match(dq.remoteaddr)
  if not known then
    local crypt = ndCrypt[dq:getProtocol()]
    if not (crypt and (ndOpen or (ndDevOpen and byid))) then return DNSAction.Drop, "" end
    -- from outside with an ID: limit per device (the own networks are exempt)
    if byid and ndIDQPS > 0 and not ndIDTake(dev, dq) then return DNSAction.Refused, "" end
  end
  if dev then dq:setTag("ndD", dev.id) end
  if ndQueryLog then dq:setTag("ndQ", "1") end
  if os.time() < ndPause then dq:setTag("ndP", "1") end
  local inside = dev and dev.inside
  if inside == nil then
    -- the server itself and the networks without label see the internal values
    inside = known and not ndOuter:match(dq.remoteaddr)
  end
  if not inside then
    local v = ndExternal(dq.qname)
    if v == "-" then dq:setTag("ndV", "nx") return DNSAction.None, "" end
    if v then
      if not ndTypeIn(v, dq.qtype) then
        dq:setTag("ndV", "ext")
        dq:setTag("ndX", v)
      end
      return DNSAction.None, ""
    end
  end
  if dev and dev.prof and not ndFind(ndPrivate, dq.qname) then
    local v = ndProfile(dev.prof, dq)
    if v then dq:setTag("ndV", v) end
  end
  return DNSAction.None, ""
end
-- an error must not open anything: from outside it closes, from home it goes on
local ndGateErr = 0
addAction(AllRule(), LuaAction(function(dq)
  local ok, act, arg = pcall(ndGate, dq)
  if ok then return act, arg end
  if os.time() - ndGateErr > 60 then
    ndGateErr = os.time()
    errlog("nodusDNS: device recognition: " .. tostring(act))
  end
  if ndHaveNets and not ndNets:match(dq.remoteaddr) then return DNSAction.Drop, "" end
  return DNSAction.None, ""
end))
-- the limit changes from the panel without restart: the new rule goes on top,
-- then the old one is removed. Only on encrypted protocols: over UDP on 53 a
-- refusal could end up at a spoofed address. It applies to whoever comes from
-- outside without an ID, both with encrypted DNS open to everyone and with "only the
-- devices with an ID" (with "nobody" nothing passes from outside); the
-- devices with an ID have their own limit, in the first rule.
local ndLimitN = 0
local ndOutside = LuaRule(function(dq)
  if not (ndOpen or ndDevOpen) or not ndHaveNets or ndNets:match(dq.remoteaddr) or not ndCrypt[dq:getProtocol()] then return false end
  local ok, _, byid = pcall(ndDevice, dq)
  return not (ok and byid)
end)
ndApplyLimit = function()
  ndLimitN = ndLimitN + 1
  addAction(AndRule({ndOutside, MaxQPSIPRule(ndQPS, 32, 56, ndQPS * 4)}), RCodeAction(DNSRCode.REFUSED), {name="ndLimit" .. ndLimitN})
  mvRuleToTop()
  if ndLimitN > 1 then rmRule("ndLimit" .. (ndLimitN - 1)) end
end
ndApplyLimit()

-- malicious addresses taken from CrowdSec (optional): crowdsec.idx tells which
-- list to use. The own networks always pass. Whoever uses a device with an
-- ID passes only if in Security "Apply also to whoever uses a
-- device with an ID" is unticked (a phone on 4G shares the address with many
-- strangers: with the option on, if the address is banned it stays out).
local ndAppRun = ndAppRunDir or "/run/nodusdns/"
local ndCsName, ndCsN, ndCsActive, ndCsSeen = "", 0, false, os.time()
local ndCsOutside = LuaRule(function(dq)
  if ndHaveNets and ndNets:match(dq.remoteaddr) then return false end
  if ndAbForIDs then return true end
  local ok, _, byid = pcall(ndDevice, dq)
  return not (ok and byid)
end)
local function ndLoadCrowdSec(now)
  local f = io.open(ndAppRun .. "crowdsec.idx", "r")
  local name = f and f:read("*l") or nil
  if f then f:close() end
  if name then
    ndCsSeen = now
    if not name:match("^crowdsec%-%d+%.txt$") then return end
  elseif now - ndCsSeen > 3600 then
    name = "" -- app stopped for an hour: the list is old, better nothing
  else
    return
  end
  if name == ndCsName then return end
  local g, n = newNMG(), 0
  if name ~= "" then
    local l = io.open(ndAppRun .. name, "r")
    if not l then return end
    for line in l:lines() do
      if line:match("^[%x%.:]+/%d+$") then
        g:addMask(line)
        n = n + 1
      end
    end
    l:close()
  end
  ndCsName = name
  local old = ndCsN
  if n > 0 then
    ndCsN = ndCsN + 1
    addAction(AndRule({NetmaskGroupRule(g), ndCsOutside}), DropAction(), {name="ndCs" .. ndCsN})
    mvRuleToTop()
  end
  if ndCsActive then rmRule("ndCs" .. old) end
  ndCsActive = n > 0
  infolog("nodusDNS: CrowdSec, " .. n .. " addresses listed")
end
local ndCsLast = 0
addMaintenanceCallback(function()
  local now = os.time()
  if now - ndCsLast < 5 then return end
  ndCsLast = now
  local ok, err = pcall(ndLoadCrowdSec, now)
  if not ok then errlog("nodusDNS: CrowdSec: " .. tostring(err)) end
end)

-- wildcards and regular expressions: regex.txt, read at the start and every 5 s. Each line is
-- "<UA|UB|LA|LB> <expression>", with many rules merged into one (RE2). The rules
-- are on top and only set a tag: the order further below decides.
local ndRxText, ndRxN, ndRxNames = "", 0, {}
local function ndLoadRegex()
  local f = io.open(dir .. "regex.txt", "r")
  if not f then return end
  local txt = f:read("*a")
  f:close()
  if txt == ndRxText then return end
  ndRxText, ndRxN = txt, ndRxN + 1
  if not RE2Rule then
    warnlog("nodusDNS: dnsdist without RE2, wildcard and regex rules not active")
    return
  end
  local old = ndRxNames
  ndRxNames = {}
  for tag, re in txt:gmatch("(%u%u) ([^\n]+)\n") do
    local name = "ndRx" .. ndRxN .. "-" .. #ndRxNames
    addAction(RE2Rule(re), SetTagAction("nd" .. tag, "1"), {name=name})
    mvRuleToTop()
    table.insert(ndRxNames, name)
  end
  for _, n in ipairs(old) do rmRule(n) end
  infolog("nodusDNS: " .. #ndRxNames .. " groups of wildcard or regex rules")
end
local function ndTryRegex()
  local ok, err = pcall(ndLoadRegex)
  if not ok then errlog("nodusDNS: regex.txt: " .. tostring(err)) end
end
ndTryRegex()
local ndRxLast = 0
addMaintenanceCallback(function()
  local now = os.time()
  if now - ndRxLast < 5 then return end
  ndRxLast = now
  ndTryRegex()
end)

-- DNS over HTTPS: Firefox, if secure DNS is not mandatory, takes 0.0.0.0 and
-- NXDOMAIN for a failure and asks the computer's DNS, getting around the block. It
-- stops only with Extended DNS Error 17 "Filtered" and without 0.0.0.0: so here the
-- answer is empty (or NXDOMAIN, or the page) with 17. Elsewhere 15.
local function ndBlocked(dq)
  local doh = ndHTTP[dq:getProtocol()]
  dq:setExtendedDNSError(doh and 17 or 15, "nodusDNS")
  if ndMode == "page" then
    if dq.qtype == DNSQType.A and ndPage4 then return DNSAction.Spoof, ndPage4 end
    if dq.qtype == DNSQType.AAAA and ndPage6 then return DNSAction.Spoof, ndPage6 end
    dq.dh:setQR(true)
    dq.dh:setRA(true)
    return DNSAction.HeaderModify, ""
  end
  if ndMode == "zero" then
    if doh then
      dq.dh:setQR(true)
      dq.dh:setRA(true)
      return DNSAction.HeaderModify, ""
    end
    if dq.qtype == DNSQType.A then return DNSAction.Spoof, "0.0.0.0" end
    if dq.qtype == DNSQType.AAAA then return DNSAction.Spoof, "::" end
    -- other types (HTTPS, MX...): empty answer (NOERROR without data)
    dq.dh:setQR(true)
    dq.dh:setRA(true)
    return DNSAction.HeaderModify, ""
  end
  return DNSAction.Nxdomain, ""
end

-- local names and safe search: value "A=ip,ip;AAAA=ip"
local function ndAnswerText(v, dq)
  local recs = {}
  for t, vals in string.gmatch(v or "", "(%u+)=([^;]+)") do
    local list = {}
    for x in string.gmatch(vals, "[^,]+") do table.insert(list, x) end
    recs[t] = list
  end
  local want = nil
  if dq.qtype == DNSQType.A then want = recs["A"] elseif dq.qtype == DNSQType.AAAA then want = recs["AAAA"] end
  if want then
    local cas = {}
    for _, ip in ipairs(want) do table.insert(cas, newCA(ip)) end
    dq:spoof(cas)
    return DNSAction.HeaderModify, ""
  end
  -- the name exists but has no records of this type: empty answer
  dq.dh:setQR(true)
  dq.dh:setRA(true)
  return DNSAction.HeaderModify, ""
end

local function ndAnswerFrom(kvs, dq)
  return ndAnswerText(kvs:lookup(dq.qname:toStringNoDot():lower(), false), dq)
end

local ndErrLast = 0

-- ---- checks on the answers: CNAME cloaking and DNS rebinding ----

local function ndHas(kvs, name)
  return kvs:lookupSuffix(name, 0, false) ~= ""
end

local function ndPrivateIP(p, off, len)
  local a, b = p:byte(off + 1), p:byte(off + 2)
  if len == 4 then
    return a == 10 or a == 127 or a == 0 or (a == 172 and b >= 16 and b <= 31)
      or (a == 192 and b == 168) or (a == 169 and b == 254) or (a == 100 and b >= 64 and b <= 127)
  end
  if len == 16 then
    if bit.band(a, 0xfe) == 0xfc then return true end -- fc00::/7
    if a == 0xfe and bit.band(b, 0xc0) == 0x80 then return true end -- fe80::/10
    local zero10 = true
    for i = 1, 10 do if p:byte(off + i) ~= 0 then zero10 = false end end
    if zero10 then
      local c, d = p:byte(off + 11), p:byte(off + 12)
      if c == 0 and d == 0 then -- :: e ::1
        local last = 0
        for i = 13, 15 do last = last + p:byte(off + i) end
        return last == 0 and p:byte(off + 16) <= 1
      end
      if c == 0xff and d == 0xff then return ndPrivateIP(p, off + 12, 4) end -- ::ffff:a.b.c.d
    end
  end
  return false
end

-- replacement answer, as for a blocked domain
local function ndBlockedResponse(dr, p, mode)
  local qlen = #dr.qname:toDNSString() + 4
  local flags1 = bit.bor(0x80, bit.band(p:byte(3), 0x79)) -- QR, opcode, RD
  local rcode, answer = 0, ""
  if mode == "page" then
    local ip = (dr.qtype == DNSQType.A and ndPage4) or (dr.qtype == DNSQType.AAAA and ndPage6)
    if ip then
      local raw = newCA(ip):getRaw()
      answer = "\192\012\000" .. string.char(#raw == 4 and 1 or 28) .. "\000\001\000\000\000\060\000" .. string.char(#raw) .. raw
    end
  elseif mode == "zero" then
    if ndHTTP[dr:getProtocol()] then
      answer = "" -- as in ndBlocked
    elseif dr.qtype == DNSQType.A then
      answer = "\192\012\000\001\000\001\000\000\000\060\000\004\000\000\000\000"
    elseif dr.qtype == DNSQType.AAAA then
      answer = "\192\012\000\028\000\001\000\000\000\060\000\016" .. string.rep("\000", 16)
    end
  else
    rcode = 3
  end
  local an = answer ~= "" and 1 or 0
  -- Extended DNS Error as in ndBlocked, if the requester uses EDNS (there is an OPT)
  local opt, o = "", newDNSPacketOverlay(p)
  for i = 0, o:getRecordsCountInSection(1) + o:getRecordsCountInSection(2) + o:getRecordsCountInSection(3) - 1 do
    local r = o:getRecord(i)
    if r.place == 3 and r.type == 41 then
      -- option 15: info code (2 bytes) and text; the lengths come from the text
      local ede = "\000" .. string.char(ndHTTP[dr:getProtocol()] and 17 or 15) .. "nodusDNS"
      opt = "\000\000\041\004\208\000\000\000\000\000" .. string.char(4 + #ede)
        .. "\000\015\000" .. string.char(#ede) .. ede
    end
  end
  dr:setContent(p:sub(1, 2) .. string.char(flags1, 0x80 + rcode, 0, 1, 0, an, 0, 0, 0, opt ~= "" and 1 or 0)
    .. p:sub(13, 12 + qlen) .. answer .. opt)
end

local function ndCheck(dr)
  local allowS, mode = ndAllow, ndMode
  -- the wildcard and regex rules do not apply here: they are tried only on the queried name
  local function isBlocked(n) return ndHas(ndHard, n) or (ndHas(ndBlock, n) and not ndHas(ndListAllow, n)) end
  if ndHas(allowS, dr.qname) then return end
  -- exception, profile without the network blocks, blocking paused
  local free = dr:getTag("ndV") == "allow" or dr:getTag("ndV") == "permit" or dr:getTag("ndP") == "1" or dr:getTag("ndUA") == "1"
    or dr:getTag("ndLA") == "1" or ndHas(ndListAllow, dr.qname)
  local p = dr:getContent()
  local o = newDNSPacketOverlay(p)
  -- only the queried name counts: a public domain that is an alias to an
  -- allowed name (or of a local zone) stays a public domain
  local trusted = ndHas(ndPrivate, dr.qname) or ndHas(ndRebindOK, dr.qname)
  for i = 0, o:getRecordsCountInSection(1) - 1 do
    local r = o:getRecord(i)
    local name = r.name
    if type(name) == "string" then name = newDNSName(name) end
    if r.place == 1 then
      -- a name in the chain different from the queried one: it is the target of an alias
      if ndCname and not free and not (name == dr.qname) and isBlocked(name) and not ndHas(allowS, name) then
        ndBlockedResponse(dr, p, mode)
        dr:setTag("ndBlocked", "cname")
        return
      end
      if ndRebind and not trusted and (r.type == DNSQType.A or r.type == DNSQType.AAAA)
        and ndPrivateIP(p, r.contentOffset, r.contentLength) then
        ndBlockedResponse(dr, p, mode == "page" and "zero" or mode)
        dr:setTag("ndBlocked", "rebind")
        return
      end
    end
  end
end

-- an error here must never break resolution: in case of problems
-- the answer passes as it is (and the error goes to the log, at most 1/min)
local function ndCheckResponse(dr)
  if ndCname or ndRebind then
    local ok, err = pcall(ndCheck, dr)
    if not ok and os.time() - ndErrLast > 60 then
      ndErrLast = os.time()
      errlog("nodusDNS: response check: " .. tostring(err))
    end
  end
  return DNSResponseAction.None, ""
end

-- message options for the app; ndD = recognised device. The blocked queries say
-- why: "blocked:" and the reason (internal/pblog)
local ndOK = {serverID="ok", exportTags="ndD"}
local function ndKO(why) return {serverID="blocked:" .. why, exportTags="ndD"} end
local function ndLocal(dq) return ndAnswerFrom(ndRecords, dq) end
local function ndSafeAnswer(dq) return ndAnswerFrom(ndSafe, dq) end

local localRule = KeyValueStoreLookupRule(ndRecords, KeyValueLookupKeyQName(false))
local allowRule = OrRule({TagRule("ndUA"), KeyValueStoreLookupRule(ndAllow, KeyValueLookupKeySuffix(0, false))})
local hardRule = OrRule({TagRule("ndUB"), KeyValueStoreLookupRule(ndHard, KeyValueLookupKeySuffix(0, false))})
local listAllowRule = OrRule({TagRule("ndLA"), KeyValueStoreLookupRule(ndListAllow, KeyValueLookupKeySuffix(0, false))})
local blockRule = OrRule({TagRule("ndLB"), KeyValueStoreLookupRule(ndBlock, KeyValueLookupKeySuffix(0, false))})
local nxRule = KeyValueStoreLookupRule(ndNX, KeyValueLookupKeySuffix(0, false))
local pAllowRule = KeyValueStoreLookupRule(ndPAllow, KeyValueLookupKeySuffix(0, false))
local pBlockRule = KeyValueStoreLookupRule(ndPBlock, KeyValueLookupKeySuffix(0, false))
-- safe search, unless the domain is blocked (and not among the exceptions).
-- Only the addresses (A, AAAA) and HTTPS/SVCB, which could suggest the real
-- IPs: MX, TXT, NS... of google.com etc. go to the resolver as always.
local safeRule = AndRule({KeyValueStoreLookupRule(ndSafe, KeyValueLookupKeyQName(false)),
  OrRule({QTypeRule(DNSQType.A), QTypeRule(DNSQType.AAAA), QTypeRule(65), QTypeRule(64)}),
  NotRule(AndRule({blockRule, NotRule(allowRule), NotRule(TagRule("ndP")), NotRule(TagRule("ndV", "permit"))}))})

-- CHAOS class (version.bind, id.server...): program, version and name of the
-- server are told to nobody
addAction(QClassRule(DNSClass.CHAOS), RCodeAction(DNSRCode.REFUSED))
-- 00) already decided by ndGate: local names seen from away from home
local function ndExtAnswer(dq) return ndAnswerText(dq:getTag("ndX"), dq) end
addAction(TagRule("ndV", "nx"), RemoteLogAction(ndLogger, nil, ndOK))
addAction(TagRule("ndV", "nx"), RCodeAction(DNSRCode.NXDOMAIN))
addAction(TagRule("ndV", "ext"), RemoteLogAction(ndLogger, nil, ndOK))
addAction(TagRule("ndV", "ext"), LuaAction(ndExtAnswer))
-- 0) local names: we answer, before everything else
addAction(localRule, RemoteLogAction(ndLogger, nil, ndOK))
addAction(localRule, LuaAction(ndLocal))
-- 0a) rules of the device profile
addAction(TagRule("ndV", "allow"), RemoteLogAction(ndLogger, nil, ndOK))
addAction(TagRule("ndV", "allow"), PoolAction(""))
addAction(TagRule("ndV", "block"), RemoteLogAction(ndLogger, nil, ndKO("profile")))
addAction(TagRule("ndV", "block"), LuaAction(ndBlocked))
addAction(TagRule("ndV", "safe"), RemoteLogAction(ndLogger, nil, ndOK))
addAction(TagRule("ndV", "safe"), LuaAction(function(dq) return ndAnswerFrom(ndSafeP, dq) end))
-- 0b) safe search (Google, Bing, DuckDuckGo, YouTube)
addAction(safeRule, RemoteLogAction(ndLogger, nil, ndOK))
addAction(safeRule, LuaAction(ndSafeAnswer))
-- 0c) services allowed by the profile: after safe search, which stays
addAction(TagRule("ndV", "permit"), RemoteLogAction(ndLogger, nil, ndOK))
addAction(TagRule("ndV", "permit"), PoolAction(""))
-- 1) exceptions: recorded and sent to the resolver, skipping the blocks
addAction(allowRule, RemoteLogAction(ndLogger, nil, ndOK))
addAction(allowRule, PoolAction(""))
-- 1b) exceptions given by the plugins
addAction(pAllowRule, RemoteLogAction(ndLogger, nil, ndOK))
addAction(pAllowRule, PoolAction(""))
-- 2) anti-bypass canary domains: always NXDOMAIN
addAction(nxRule, RemoteLogAction(ndLogger, nil, ndKO("bypass")))
addAction(nxRule, SetExtendedDNSErrorAction(15, "nodusDNS"))
addAction(nxRule, RCodeAction(DNSRCode.NXDOMAIN))
-- 2b) blocking paused: go to the resolver, skipping all the blocks below
addAction(TagRule("ndP"), RemoteLogAction(ndLogger, nil, ndOK))
addAction(TagRule("ndP"), PoolAction(""))
-- 3) blocked (with Extended DNS Error, see ndBlocked): first the ones chosen by
-- hand (personal and services), on which the list exceptions do not apply
addAction(hardRule, RemoteLogAction(ndLogger, nil, ndKO("personal")))
addAction(hardRule, LuaAction(ndBlocked))
-- 3b) blocked by the plugins (for example on a schedule)
addAction(pBlockRule, RemoteLogAction(ndLogger, nil, ndKO("plugin")))
addAction(pBlockRule, LuaAction(ndBlocked))
-- 3c) exceptions of the lists
addAction(listAllowRule, RemoteLogAction(ndLogger, nil, ndOK))
addAction(listAllowRule, PoolAction(""))
-- 3d) lists
addAction(blockRule, RemoteLogAction(ndLogger, nil, ndKO("list")))
addAction(blockRule, LuaAction(ndBlocked))
-- 4) everything else
addAction(AllRule(), RemoteLogAction(ndLogger, nil, ndOK))
-- 5) answers: aliases to blocked domains and DNS rebinding. The changed
-- answers are reported to the app for the counters.
-- (not on the ones from the DoH forwarders, ndOut: they are checked on the way
-- back from the Recursor to the device)
addResponseAction(NotRule(TagRule("ndOut")), LuaResponseAction(ndCheckResponse))
for _, why in ipairs({"cname", "rebind"}) do
  addResponseAction(TagRule("ndBlocked", why), RemoteLogResponseAction(ndLogger, nil, false, ndKO(why)))
end
-- 6) query log plugin on: every answer goes to the app, from the resolver or
-- given here (local names, blocks). Off: ndQ is never set and nothing is sent.
addResponseAction(TagRule("ndQ"), RemoteLogResponseAction(ndLogger, nil, true, {serverID="resolver", exportTags="ndD"}))
addSelfAnsweredResponseAction(TagRule("ndQ"), RemoteLogResponseAction(ndLogger, nil, true, {serverID="local", exportTags="ndD"}))

-- Ports and addresses chosen in the panel (Settings › Protocols): listen.conf,
-- read only at start (listen-apply.sh restarts dnsdist). Without the file
-- setLocal/addLocal and the nd* variables of dnsdist.conf apply. off= lists the
-- protocols turned off; a file without that line predates the switches.
local ndListenAddrs = nil
local ndOff = {dnscrypt=true}
local ndDNSCryptPort = 5443
do
  local f = io.open(dir .. "listen.conf", "r")
  if f then
    local addrs, kv = {}, {}
    for line in f:lines() do
      local a = line:match("^addr=([%x%.:]+)$")
      if a then table.insert(addrs, a) end
      local k, v = line:match("^(%w+)=(%d+)$")
      if k then kv[k] = tonumber(v) end
      local off = line:match("^off=([%w,]*)$")
      if off then
        ndOff = {}
        for p in off:gmatch("[^,]+") do ndOff[p] = true end
      end
    end
    f:close()
    if kv.dns and kv.dot and kv.https then
      if #addrs == 0 then
        addrs = {"0.0.0.0"}
        local f6 = io.open("/proc/net/if_inet6", "r")
        if f6 then
          if f6:read("*l") then table.insert(addrs, "::") end
          f6:close()
        end
      end
      ndListenAddrs = addrs
      for i, a in ipairs(addrs) do
        local hp = (a:find(":") and ("[" .. a .. "]") or a) .. ":" .. kv.dns
        if i == 1 then setLocal(hp, {reusePort=true}) else addLocal(hp, {reusePort=true}) end
        addLocal(hp, {reusePort=true})
      end
      ndDoTPort, ndDoQPort, ndDoH3Port = kv.dot, kv.doq or kv.dot, kv.doh3 or kv.https
      ndDNSCryptPort = kv.dnscrypt or ndDNSCryptPort
      infolog("nodusDNS: listening from listen.conf on " .. table.concat(addrs, ", ") .. ", DNS " .. kv.dns)
    else
      warnlog("nodusDNS: listen.conf incomplete, ignored")
    end
  end
end

-- DoH through the panel (as in AdGuard Home): the HTTPS page of
-- nodusDNS forwards /dns-query here, in plain text and only locally, with
-- X-Forwarded-For = device address (it applies to rules and ACLs).
-- In dnsdist.conf: ndDoHBackend = "127.0.0.1:8053" (doh_backend in config.yaml).
if ndDoHBackend and not ndOff.doh then
  addDOHLocal(ndDoHBackend, nil, nil, {"/dns-query"}, {exactPathMatching=false, trustForwardedForHeader=true, library="nghttp2"})
  infolog("nodusDNS: DoH from the panel on " .. ndDoHBackend)
end

-- DoH forwarders (Resolution): the Recursor cannot do DoH, dnsdist can. The
-- Recursor sends its queries to this local port and from here they go out in DoH:
--   device -> dnsdist -> Recursor -> dnsdist (ndDoHOut) -> DoH forwarder
-- In dnsdist.conf: ndDoHOut = "127.0.0.1:5309" (doh_out in config.yaml). The port
-- and the DoH thread exist only from the start, so they are always ready; the
-- servers are in doh_out.txt ("IP:port name path" lines), reread every second and
-- changed without restart. The certificate is always verified.
if ndDoHOut then
  addLocal(ndDoHOut)
  setOutgoingDoHWorkerThreads(1)
  setPoolServerPolicy(leastOutstanding, "ndDoHOut")
  -- on top of everything: without these two rules the query would go back to
  -- the Recursor, round and round, and would be filtered and counted twice
  local port = tonumber(ndDoHOut:match(":(%d+)$"))
  addAction(DSTPortRule(port), PoolAction("ndDoHOut"), {name="ndDoHOutPool"})
  mvRuleToTop()
  addAction(DSTPortRule(port), SetTagAction("ndOut", "1"), {name="ndDoHOutTag"})
  mvRuleToTop()

  local servers, last = {}, nil
  local function load()
    local f = io.open(dir .. "doh_out.txt", "r")
    if not f then return end
    local txt = f:read("*a")
    f:close()
    if txt == last then return end
    last = txt
    local want, n = {}, 0
    -- first the new ones, then away the old ones; the others keep their connections
    for line in txt:gmatch("[^\n]+") do
      local addr, host, path = line:match("^(%S+) (%S+) (/%S*)$")
      if addr and not want[line] then
        want[line] = true
        if not servers[line] then
          -- lazy: one check when added, then only after a failure (every 5 s until it is back)
          local ok, s = pcall(newServer, {address=addr, name=host .. " " .. addr, pool="ndDoHOut",
            tls="openssl", subjectName=host, dohPath=path, validateCertificates=true, caStore=ndDoHOutCA,
            tcpConnectTimeout=2, healthCheckMode="lazy", lazyHealthCheckFailedInterval=5})
          if ok and s then servers[line] = s
          else errlog("nodusDNS: DoH forwarder " .. host .. " " .. addr .. ": " .. tostring(s)) end
        end
      end
    end
    for line, s in pairs(servers) do
      if want[line] then n = n + 1 else
        rmServer(s)
        servers[line] = nil
      end
    end
    infolog("nodusDNS: DoH forwarders, " .. n .. " addresses")
  end
  local function try()
    local ok, err = pcall(load)
    if not ok then errlog("nodusDNS: doh_out.txt: " .. tostring(err)) end
  end
  try()
  addMaintenanceCallback(try)
end

-- DoT (853) and DoH (443) for the clients: on only if the certificate is there.
-- In dnsdist.conf: ndTLSAddr = "192.168.1.10", or a list of addresses
-- {"0.0.0.0", "::"} (added by install.sh).
-- ndDoHTLS = false: no dnsdist DoH on 443/tcp (the port belongs to the panel).
if ndTLSAddr or ndListenAddrs then
  local cert = ndTLSCert or "/etc/nodusdns/tls/fullchain.pem"
  local key = ndTLSKey or "/etc/nodusdns/tls/privkey.pem"
  local fc, fk = io.open(cert, "r"), io.open(key, "r")
  local list = ndListenAddrs or (type(ndTLSAddr) == "table" and ndTLSAddr or {ndTLSAddr})
  local on, off = {}, {}
  local function ndNote(name, ok) table.insert(ok and on or off, name) end
  if fc and fk then
    local okq, okh = true, true
    for _, a in ipairs(list) do
      local h = a:find(":") and ("[" .. a .. "]") or a
      -- a proxy in front (PROXY protocol) sends its line before TLS.
      -- maxInFlight: several queries in parallel on the same connection, so
      -- a slow one (name not cached) does not make the cached ones wait
      -- (by default dnsdist serves them one at a time). In dnsdist.conf: ndDoTInFlight.
      if not ndOff.dot then
        addTLSLocal(h .. ":" .. (ndDoTPort or 853), cert, key, {proxyProtocolOutsideTLS=true, maxInFlight=tonumber(ndDoTInFlight) or 100})
      end
      if ndDoHTLS ~= false and not ndOff.doh then
        addDOHLocal(h .. ":" .. (ndDoHPort or 443), cert, key, {"/dns-query"}, {exactPathMatching=false, proxyProtocolOutsideTLS=true})
      end
      -- DoQ (853/udp) and DoH3 (443/udp): only if dnsdist is built with
      -- quiche (official PowerDNS packages, not the Ubuntu ones)
      okq = not ndOff.doq and pcall(addDOQLocal, h .. ":" .. (ndDoQPort or 853), cert, key) and okq
      okh = not ndOff.doh3 and pcall(addDOH3Local, h .. ":" .. (ndDoH3Port or 443), cert, key) and okh
    end
    ndNote("DoT", not ndOff.dot)
    ndNote("DoQ", okq)
    ndNote("DoH3", okh)
  else
    infolog("nodusDNS: certificate missing or unreadable, DoT, DoQ and DoH3 off")
  end
  -- DNSCrypt does not use the TLS certificate: the keys are created by the app. There are two
  -- pairs, the one in use and the previous one: so the change interrupts nobody.
  if not ndOff.dnscrypt then
    local d = ndDNSCryptDir or (cert:match("^(.*)/[^/]*$") .. "/dnscrypt")
    local fp = io.open(d .. "/provider", "r")
    local provider = fp and fp:read("*l")
    if fp then fp:close() end
    local ok, err = provider ~= nil, "keys missing"
    if provider then
      for _, a in ipairs(list) do
        local h = a:find(":") and ("[" .. a .. "]") or a
        ok, err = pcall(addDNSCryptBind, h .. ":" .. ndDNSCryptPort, provider, {d .. "/1.cert", d .. "/2.cert"}, {d .. "/1.key", d .. "/2.key"})
        if not ok then break end
      end
    end
    if not ok then warnlog("nodusDNS: DNSCrypt not available: " .. tostring(err)) end
    ndNote("DNSCrypt", ok)
  end
  if fc then fc:close() end
  if fk then fk:close() end
  infolog("nodusDNS: on " .. table.concat(list, ", ") .. " active: " .. table.concat(on, ", ")
    .. (#off > 0 and ("; off or not available: " .. table.concat(off, ", ")) or ""))
end
