/** GET raises on wrong types. A malformed revocation key must never look absent. */
export const READ = `
local values = {}
for i, key in ipairs(KEYS) do values[i] = redis.call('GET', key) end
return values
`;

/**
 * KEYS contains conditions followed by new and replacement records.
 * ARGV contains counts, deadlines, expected values, then payload/deadline pairs.
 * Only one MSET changes authority. TTLs are applied to the new values afterwards.
 */
export const COMMIT = `
local checks, inserts = tonumber(ARGV[1]), tonumber(ARGV[2])
local expiry, deadline = tonumber(ARGV[3]), tonumber(ARGV[4])
for i = 1, checks do
  local current = redis.call('GET', KEYS[i])
  local expected = ARGV[4 + i]
  if expected == '' then
    if current then return 'conflict' end
  elseif current ~= expected then return 'conflict' end
end

local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
if deadline > 0 and now >= deadline then return 'cancelled' end
if expiry > 0 and now >= expiry then return 'expired' end
for i = checks + 1, checks + inserts do
  if redis.call('EXISTS', KEYS[i]) == 1 then return 'collision' end
end

local writes, expirations = {}, {}
local offset = 4 + checks
for i = checks + 1, #KEYS do
  local key = KEYS[i]
  local timestamp = ARGV[offset + 2]
  if not redis.acl_check_cmd('PEXPIREAT', key, timestamp) then return 'permission' end
  table.insert(writes, key)
  table.insert(writes, ARGV[offset + 1])
  expirations[key] = timestamp
  offset = offset + 2
end
redis.call('MSET', unpack(writes))
for key, timestamp in pairs(expirations) do redis.call('PEXPIREAT', key, timestamp) end
return 'committed'
`;
