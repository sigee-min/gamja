local pending = {status = "Progressing", message = "Waiting for reconciliation"}
local status = obj.status or {}
if not status.observedGeneration or status.observedGeneration < obj.metadata.generation then
  return pending
end

local conditions = {}
for _, c in ipairs(status.conditions or {}) do
  conditions[c.type] = c
end
local ready = conditions.Ready
if status.expired == true or (ready and ready.status == "False" and ready.reason == "Expired") then
  return {status = "Suspended", message = "Preview TTL expired"}
end
local degraded = conditions.Degraded
if degraded and degraded.status == "True" then
  return {status = "Degraded", message = degraded.reason}
end
local synced = conditions.Synced
if not synced or synced.status == "Unknown" or synced.reason == "Applying" then
  return pending
end
if synced.status == "False" then
  if synced.reason == "StackBusy" or synced.reason == "Drifted" then
    return pending
  end
  return {status = "Degraded", message = synced.reason}
end
if ready and ready.status == "True" then
  return {status = "Healthy", message = "Preview is ready"}
end
return pending
