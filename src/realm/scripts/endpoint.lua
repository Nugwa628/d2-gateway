-- gs-endpoint
if redis.call('PTTL', KEYS[1]) <= 0 then return false end
return redis.call('GET', KEYS[1])
