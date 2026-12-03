-- TP-Link TDP / OneMesh Wireshark dissector, experimental 0.2.0-dev
-- SPDX-License-Identifier: MIT
-- Original implementation. Protocol references and validation notes: README.md.
-- Supported wire format: version 1, type 0xf0, big-endian 16-byte header.
-- Unknown flags/byte 7/serial semantics are deliberately not inferred.

local tdp = Proto("tdp", "TP-Link Discovery Protocol (OneMesh)")
local HEADER_LEN = 16
local CRC_DISABLED, CRC_GOOD, CRC_MISMATCH, CRC_UNAVAILABLE = 0, 1, 2, 3
local checksum_status = {
    [CRC_DISABLED] = "Not checked (disabled)",
    [CRC_GOOD] = "Matches documented CRC-32 scheme",
    [CRC_MISMATCH] = "Does not match documented CRC-32 scheme",
    [CRC_UNAVAILABLE] = "Not checked (incomplete or inconsistent length)"
}

local f = {
    header = ProtoField.bytes("tdp.header", "Captured header"),
    version = ProtoField.uint8("tdp.version", "Protocol version", base.DEC),
    msg_type = ProtoField.uint8("tdp.type", "Message type", base.HEX,
        {[0xf0] = "OneMesh"}),
    opcode = ProtoField.uint16("tdp.opcode", "Operation code", base.HEX),
    length = ProtoField.uint16("tdp.length", "Declared body length", base.DEC),
    flags = ProtoField.uint8("tdp.flags", "Flags (meanings unconfirmed)", base.HEX),
    reserved = ProtoField.uint8("tdp.reserved", "Byte 7 (variant-dependent)", base.HEX),
    serial = ProtoField.uint32("tdp.serial", "Message serial (meaning unconfirmed)", base.DEC_HEX),
    checksum = ProtoField.uint32("tdp.checksum", "Stored checksum", base.HEX),
    calculated_checksum = ProtoField.uint32("tdp.checksum.calculated", "Calculated CRC-32", base.HEX),
    checksum_status = ProtoField.uint8("tdp.checksum.status", "Checksum status", base.DEC, checksum_status),
    captured_length = ProtoField.uint32("tdp.captured_length", "Captured UDP payload length", base.DEC),
    reported_length = ProtoField.uint32("tdp.reported_length", "Reported UDP payload length", base.DEC),
    expected_length = ProtoField.uint32("tdp.expected_length", "Expected UDP payload length", base.DEC),
    length_valid = ProtoField.bool("tdp.length_valid", "Declared length agrees with reported length"),
    truncated = ProtoField.bool("tdp.truncated", "Capture contains fewer bytes than reported"),
    payload = ProtoField.bytes("tdp.payload", "Captured message body (original bytes)"),
    trailing_data = ProtoField.bytes("tdp.trailing_data", "Captured bytes beyond declared message"),
    payload_encoding = ProtoField.string("tdp.payload_encoding", "Body interpretation"),
    decoded_payload = ProtoField.bytes("tdp.decoded_payload", "XOR-decoded body"),
    payload_text = ProtoField.string("tdp.payload_text", "Validated JSON text"),
    json_error = ProtoField.string("tdp.json_error", "JSON interpretation note"),
    method = ProtoField.string("tdp.method", "Advertised JSON method"),
    model = ProtoField.string("tdp.device.model", "Advertised model"),
    mac = ProtoField.string("tdp.device.mac", "Advertised MAC string"),
    ip = ProtoField.string("tdp.device.ip", "Advertised IP string"),
    product_type = ProtoField.string("tdp.device.product_type", "Advertised product type"),
    onemesh_role = ProtoField.string("tdp.device.onemesh_role", "Advertised OneMesh role"),
    group_id = ProtoField.string("tdp.device.group_id", "Advertised group identifier"),
    operation_mode = ProtoField.string("tdp.device.operation_mode", "Advertised operation mode")
}
for bit_number = 0, 7 do
    f["flag_bit_" .. bit_number] = ProtoField.bool("tdp.flags.bit" .. bit_number,
        "Bit " .. bit_number .. " (meaning unconfirmed)", 8, nil, 2 ^ bit_number)
end
tdp.fields = f

local e = {
    truncated = ProtoExpert.new("tdp.expert.truncated", "Capture is truncated",
        expert.group.UNDECODED, expert.severity.WARN),
    short_header = ProtoExpert.new("tdp.expert.short_header", "Incomplete TDP header",
        expert.group.UNDECODED, expert.severity.WARN),
    length = ProtoExpert.new("tdp.expert.length", "TDP and UDP payload lengths disagree",
        expert.group.MALFORMED, expert.severity.WARN),
    checksum = ProtoExpert.new("tdp.expert.checksum", "CRC-32 scheme mismatch",
        expert.group.CHECKSUM, expert.severity.WARN),
    json = ProtoExpert.new("tdp.expert.json", "Body not decoded as a JSON object",
        expert.group.UNDECODED, expert.severity.NOTE),
    json_dissector = ProtoExpert.new("tdp.expert.json_dissector", "Built-in JSON dissection unavailable",
        expert.group.UNDECODED, expert.severity.NOTE)
}
tdp.experts = e

tdp.prefs.ports = Pref.range("UDP ports", "20002",
    "Ports to bind to this experimental OneMesh dissector. Empty disables automatic binding; Decode As remains available.", 65535)
tdp.prefs.verify_checksum = Pref.bool("Verify documented CRC-32 scheme", true,
    "Substitute 5a6b7c8d at offsets 12-15 and calculate IEEE CRC-32 over the complete message. A mismatch may indicate another variant.")
tdp.prefs.decode_probe = Pref.bool("Try OneMesh probe XOR decoding", true,
    "For opcode 0x0001 only, attempt the documented chained XOR with initial byte 0xfa. Accept complete validated JSON objects only.")
tdp.prefs.decode_json = Pref.bool("Interpret JSON bodies", true,
    "Validate JSON objects, expose selected string fields, and show Wireshark's JSON tree when available.")

-- Wireshark supplies bit/bit32 depending on its Lua build. The arithmetic
-- fallback keeps this file loadable on Lua versions without either library.
local bitlib = rawget(_G, "bit32") or rawget(_G, "bit")
local function xor_arithmetic(a, b)
    local value, place = 0, 1
    for _ = 1, 32 do
        local aa, bb = a % 2, b % 2
        if aa ~= bb then value = value + place end
        a, b, place = math.floor(a / 2), math.floor(b / 2), place * 2
    end
    return value
end
local bxor = bitlib and function(a, b) return bitlib.bxor(a, b) % 4294967296 end or xor_arithmetic
local crc_table = {}
for index = 0, 255 do
    local value = index
    for _ = 1, 8 do
        if value % 2 == 1 then
            value = bxor(math.floor(value / 2), 0xedb88320)
        else
            value = math.floor(value / 2)
        end
    end
    crc_table[index] = value
end

local function documented_crc32(raw)
    local crc = 0xffffffff
    local replacement = {0x5a, 0x6b, 0x7c, 0x8d}
    for i = 1, #raw do
        local byte = (i >= 13 and i <= 16) and replacement[i - 12] or raw:byte(i)
        crc = bxor(math.floor(crc / 256), crc_table[bxor(crc % 256, byte)])
    end
    return bxor(crc, 0xffffffff)
end

local function decode_probe_xor(raw)
    local previous, out = 0xfa, {}
    for i = 1, #raw do
        local current = raw:byte(i)
        out[i] = string.char(bxor(current, previous))
        previous = current
    end
    return table.concat(out)
end

-- JSON_HELPERS_BEGIN
-- Original, bounded JSON reader for optional payload interpretation.
-- It deliberately accepts only object roots and rejects duplicate keys,
-- raw NUL bytes, invalid UTF-8, non-finite numbers and nesting beyond 64.
-- No globals, modules or Lua-version-specific bitwise syntax are required.
local JSON_OBJECT = {}
local JSON_ARRAY = {}
local JSON_NULL = {}

local function is_json_object(value)
    return type(value) == "table" and getmetatable(value) == JSON_OBJECT
end

local function parse_json_object(text)
    if type(text) ~= "string" then return nil, "JSON input is not a string" end
    if #text > 65535 then return nil, "JSON input exceeds 65535 bytes" end
    if text:find("\0", 1, true) then return nil, "Raw NUL in JSON input" end

    local pos, size = 1, #text
    local function fail(message) error(message .. " at byte " .. pos, 0) end
    local function space()
        while pos <= size do
            local b = text:byte(pos)
            if b ~= 32 and b ~= 9 and b ~= 10 and b ~= 13 then break end
            pos = pos + 1
        end
    end
    local function digit(b) return b ~= nil and b >= 48 and b <= 57 end
    local function hex4()
        local hex = text:sub(pos, pos + 3)
        if #hex ~= 4 or hex:find("[^0-9a-fA-F]") then fail("Invalid Unicode escape") end
        pos = pos + 4
        return tonumber(hex, 16)
    end
    local function utf8_encode(cp)
        if cp < 128 then return string.char(cp) end
        if cp < 2048 then
            return string.char(192 + math.floor(cp / 64), 128 + cp % 64)
        end
        if cp < 65536 then
            return string.char(224 + math.floor(cp / 4096),
                128 + math.floor(cp / 64) % 64, 128 + cp % 64)
        end
        return string.char(240 + math.floor(cp / 262144),
            128 + math.floor(cp / 4096) % 64,
            128 + math.floor(cp / 64) % 64, 128 + cp % 64)
    end
    local simple = { ['"'] = '"', ["\\"] = "\\", ["/"] = "/",
        b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }

    local function parse_string()
        pos = pos + 1 -- Opening quotation mark was already checked.
        local parts = {}
        while pos <= size do
            local b = text:byte(pos)
            if b == 34 then
                pos = pos + 1
                return table.concat(parts)
            elseif b == 92 then
                pos = pos + 1
                local esc = text:sub(pos, pos)
                pos = pos + 1
                if simple[esc] then
                    parts[#parts + 1] = simple[esc]
                elseif esc == "u" then
                    local cp = hex4()
                    if cp >= 55296 and cp <= 56319 then
                        if text:sub(pos, pos + 1) ~= "\\u" then fail("Missing low surrogate") end
                        pos = pos + 2
                        local low = hex4()
                        if low < 56320 or low > 57343 then fail("Invalid low surrogate") end
                        cp = 65536 + (cp - 55296) * 1024 + low - 56320
                    elseif cp >= 56320 and cp <= 57343 then
                        fail("Unpaired low surrogate")
                    end
                    parts[#parts + 1] = utf8_encode(cp)
                else
                    fail("Invalid string escape")
                end
            elseif b < 32 then
                fail("Unescaped control character")
            elseif b < 128 then
                parts[#parts + 1] = string.char(b)
                pos = pos + 1
            else
                local count, cp, minimum
                if b >= 194 and b <= 223 then count, cp, minimum = 2, b - 192, 128
                elseif b >= 224 and b <= 239 then count, cp, minimum = 3, b - 224, 2048
                elseif b >= 240 and b <= 244 then count, cp, minimum = 4, b - 240, 65536
                else fail("Invalid UTF-8 leading byte") end
                for offset = 1, count - 1 do
                    local next_byte = text:byte(pos + offset)
                    if not next_byte or next_byte < 128 or next_byte > 191 then
                        fail("Invalid UTF-8 continuation byte")
                    end
                    cp = cp * 64 + next_byte - 128
                end
                if cp < minimum or cp > 1114111 or (cp >= 55296 and cp <= 57343) then
                    fail("Invalid UTF-8 code point")
                end
                parts[#parts + 1] = text:sub(pos, pos + count - 1)
                pos = pos + count
            end
        end
        fail("Unterminated string")
    end

    local function parse_number()
        local start = pos
        if text:sub(pos, pos) == "-" then pos = pos + 1 end
        if text:byte(pos) == 48 then
            pos = pos + 1
            if digit(text:byte(pos)) then fail("Leading zero in number") end
        elseif digit(text:byte(pos)) then
            repeat pos = pos + 1 until not digit(text:byte(pos))
        else fail("Missing integer digits") end
        if text:sub(pos, pos) == "." then
            pos = pos + 1
            if not digit(text:byte(pos)) then fail("Missing fractional digits") end
            repeat pos = pos + 1 until not digit(text:byte(pos))
        end
        local ch = text:sub(pos, pos)
        if ch == "e" or ch == "E" then
            pos = pos + 1
            ch = text:sub(pos, pos)
            if ch == "+" or ch == "-" then pos = pos + 1 end
            if not digit(text:byte(pos)) then fail("Missing exponent digits") end
            repeat pos = pos + 1 until not digit(text:byte(pos))
        end
        local value = tonumber(text:sub(start, pos - 1))
        if not value or value == math.huge or value == -math.huge then
            fail("Number outside finite Lua numeric range")
        end
        return value
    end

    local parse_value
    local function parse_container(depth, object)
        if depth > 64 then fail("JSON nesting exceeds 64") end
        pos = pos + 1
        space()
        local result = setmetatable({}, object and JSON_OBJECT or JSON_ARRAY)
        local closing = object and "}" or "]"
        if text:sub(pos, pos) == closing then pos = pos + 1; return result end
        while true do
            local key
            if object then
                if text:sub(pos, pos) ~= '"' then fail("Expected object key") end
                key = parse_string()
                if result[key] ~= nil then fail("Duplicate object key") end
                space()
                if text:sub(pos, pos) ~= ":" then fail("Expected colon") end
                pos = pos + 1
                space()
            else key = #result + 1 end
            result[key] = parse_value(depth)
            space()
            local ch = text:sub(pos, pos)
            if ch == closing then pos = pos + 1; return result end
            if ch ~= "," then fail("Expected comma or closing delimiter") end
            pos = pos + 1
            space()
        end
    end

    parse_value = function(depth)
        local ch = text:sub(pos, pos)
        if ch == "{" then return parse_container(depth + 1, true) end
        if ch == "[" then return parse_container(depth + 1, false) end
        if ch == '"' then return parse_string() end
        if ch == "-" or digit(text:byte(pos)) then return parse_number() end
        if text:sub(pos, pos + 3) == "true" then pos = pos + 4; return true end
        if text:sub(pos, pos + 4) == "false" then pos = pos + 5; return false end
        if text:sub(pos, pos + 3) == "null" then pos = pos + 4; return JSON_NULL end
        fail("Expected JSON value")
    end

    local ok, result = pcall(function()
        space()
        if text:sub(pos, pos) ~= "{" then fail("Expected JSON object root") end
        local value = parse_value(0)
        space()
        if pos <= size then fail("Trailing JSON data") end
        return value
    end)
    if not ok then return nil, result end
    return result
end
-- JSON_HELPERS_END

local json_dissector = Dissector.get("json")
local function generated(tree, field, value)
    return tree:add(field, value):set_generated()
end

local device_fields = {
    {"model", f.model}, {"mac", f.mac}, {"ip", f.ip},
    {"product_type", f.product_type}, {"onemesh_role", f.onemesh_role},
    {"group_id", f.group_id}, {"operation_mode", f.operation_mode}
}

local function is_metadata_string(value)
    -- Escaped controls are legal JSON, but NUL can truncate a displayed string.
    -- Keep these values in the full JSON instead of publishing misleading aliases.
    return type(value) == "string" and not value:find("[%z\1-\31\127]")
end

local function expose_json(text, object, transformed, body_range, pinfo, subtree)
    local decoded_tvb
    if transformed then
        decoded_tvb = ByteArray.new(text, true):tvb("TDP OneMesh XOR-decoded JSON")
        subtree:add(f.decoded_payload, decoded_tvb())
    else
        decoded_tvb = body_range:tvb()
    end
    local json_tree = subtree:add(f.payload_text, decoded_tvb())
    if is_metadata_string(object.method) then generated(subtree, f.method, object.method) end
    if is_json_object(object.data) then
        for _, entry in ipairs(device_fields) do
            local value = object.data[entry[1]]
            if is_metadata_string(value) then generated(subtree, entry[2], value) end
        end
    end
    if json_dissector then
        local ok = pcall(function() json_dissector:call(decoded_tvb, pinfo, json_tree) end)
        if not ok then json_tree:add_proto_expert_info(e.json_dissector,
            "Built-in JSON dissector failed; validated JSON text and selected fields remain available") end
    else
        json_tree:add_proto_expert_info(e.json_dissector,
            "Built-in JSON dissector is unavailable; validated JSON text and selected fields remain available")
    end
end

local function interpret_body(tvb, declared_length, opcode, pinfo, subtree)
    if declared_length == 0 then return "empty" end
    if not tdp.prefs.decode_json then return "opaque (JSON interpretation disabled)" end
    local body_range = tvb(HEADER_LEN, declared_length)
    local raw = body_range:raw()
    local object, err = parse_json_object(raw)
    if object then
        expose_json(raw, object, false, body_range, pinfo, subtree)
        return "plaintext JSON"
    end
    if opcode == 0x0001 and tdp.prefs.decode_probe then
        local decoded = decode_probe_xor(raw)
        local decoded_object, decoded_error = parse_json_object(decoded)
        if decoded_object then
            expose_json(decoded, decoded_object, true, body_range, pinfo, subtree)
            return "OneMesh XOR (0xfa)"
        end
        generated(subtree, f.json_error, "Probe XOR candidate rejected: " .. tostring(decoded_error))
        subtree:add_proto_expert_info(e.json,
            "Neither plaintext nor documented probe XOR produced an accepted JSON object; original bytes retained")
    elseif raw:match("^%s*{") then
        generated(subtree, f.json_error, "Plaintext JSON candidate rejected: " .. tostring(err))
        subtree:add_proto_expert_info(e.json,
            "Body begins like JSON but did not pass the bounded JSON-object validator; original bytes retained")
    end
    return "opaque (format unresolved)"
end

function tdp.dissector(tvb, pinfo, tree)
    local captured, reported = tvb:len(), tvb:reported_len()
    -- Two bytes establish the only supported signature. Never claim every
    -- UDP/20002 packet, or an unsupported variant, merely because of its port.
    if captured < 2 or tvb(0, 1):uint() ~= 1 or tvb(1, 1):uint() ~= 0xf0 then return 0 end
    local subtree = tree:add(tdp, tvb(), "TP-Link Discovery Protocol (observed OneMesh v1 format)")
    local header_tree = subtree:add(f.header, tvb(0, math.min(captured, HEADER_LEN)))
    generated(subtree, f.captured_length, captured)
    generated(subtree, f.reported_length, reported)
    generated(subtree, f.truncated, captured < reported)
    if captured < reported then
        subtree:add_proto_expert_info(e.truncated,
            string.format("Capture has %u of %u reported UDP payload bytes; missing bytes were not decoded", captured, reported))
    end

    -- Each field is checked separately so even a partial header is useful.
    local fields = {
        {f.version, 0, 1}, {f.msg_type, 1, 1}, {f.opcode, 2, 2},
        {f.length, 4, 2}, {f.flags, 6, 1}, {f.reserved, 7, 1},
        {f.serial, 8, 4}, {f.checksum, 12, 4}
    }
    for _, entry in ipairs(fields) do
        if captured >= entry[2] + entry[3] then
            local field_tree = header_tree:add(entry[1], tvb(entry[2], entry[3]))
            if entry[1] == f.flags then
                for bit_number = 0, 7 do field_tree:add(f["flag_bit_" .. bit_number], tvb(6, 1)) end
            end
        end
    end

    local declared = captured >= 6 and tvb(4, 2):uint() or nil
    local expected = declared and HEADER_LEN + declared or nil
    if expected then
        generated(subtree, f.expected_length, expected)
        generated(subtree, f.length_valid, expected == reported)
        if expected ~= reported then
            subtree:add_proto_expert_info(e.length,
                string.format("Header declares %u body bytes (%u with header), but UDP reports %u payload bytes", declared, expected, reported))
        end
    end

    if captured < HEADER_LEN then
        subtree:add_proto_expert_info(e.short_header,
            string.format("Only %u of the 16 header bytes are captured", captured))
        generated(subtree, f.checksum_status, CRC_UNAVAILABLE)
        generated(subtree, f.payload_encoding, "not interpreted (incomplete header)")
        pinfo.cols.protocol = "TDP"
        pinfo.cols.info = "OneMesh v1 | incomplete header"
        return captured
    end

    local opcode, serial = tvb(2, 2):uint(), tvb(8, 4):uint()
    local available_body = math.min(declared, math.max(0, captured - HEADER_LEN))
    if available_body > 0 then subtree:add(f.payload, tvb(HEADER_LEN, available_body)) end
    if captured > expected then subtree:add(f.trailing_data, tvb(expected, captured - expected)) end
    local complete = captured == reported and expected == reported
    local status = CRC_DISABLED
    if tdp.prefs.verify_checksum then
        status = CRC_UNAVAILABLE
        if complete then
            local calculated = documented_crc32(tvb:raw(0, expected))
            generated(subtree, f.calculated_checksum, calculated)
            status = calculated == tvb(12, 4):uint() and CRC_GOOD or CRC_MISMATCH
            if status == CRC_MISMATCH then
                subtree:add_proto_expert_info(e.checksum,
                    "Stored checksum differs from the documented OneMesh CRC-32 scheme; check capture integrity and protocol variant")
            end
        end
    end
    generated(subtree, f.checksum_status, status)

    local interpretation = "not interpreted (incomplete or inconsistent length)"
    if complete then interpretation = interpret_body(tvb, declared, opcode, pinfo, subtree) end
    generated(subtree, f.payload_encoding, interpretation)
    -- Set columns after any child dissector, preserving the TDP packet summary.
    local summary = string.format("OneMesh v1 | Opcode 0x%04x | Serial %u | Body %u B | %s",
        opcode, serial, declared, interpretation)
    if status == CRC_GOOD then summary = summary .. " | CRC match"
    elseif status == CRC_MISMATCH then summary = summary .. " | CRC mismatch" end
    if not complete then summary = summary .. " | check lengths" end
    pinfo.cols.protocol, pinfo.cols.info = "TDP", summary
    return captured
end

local udp_table = DissectorTable.get("udp.port")
udp_table:add_for_decode_as(tdp)
local registered_ports
local function update_ports()
    local ports = tdp.prefs.ports
    if ports == registered_ports then return end
    if registered_ports and registered_ports ~= "" then udp_table:remove(registered_ports, tdp) end
    if ports ~= "" then udp_table:add(ports, tdp) end
    registered_ports = ports
end
tdp.prefs_changed = update_ports
update_ports()
