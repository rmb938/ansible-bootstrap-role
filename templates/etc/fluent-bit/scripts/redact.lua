-- {{ ansible_managed }}
--
-- Keep command arguments (which can hold passwords and tokens) out of the shipped logs: only the
-- program is kept. Best effort. The record formats are from sudo's lib/eventlog/eventlog.c and
-- libaudit's audit_log_user_command().

-- Same test as libaudit's audit_value_needs_encoding(): `"`, control characters, space and
-- anything outside printable ASCII.
local function needs_encoding(s)
  return s:find('[%z\1-\32"\127-\255]') ~= nil
end

local function hex_decode(s)
  return (s:gsub("%x%x", function(h) return string.char(tonumber(h, 16)) end))
end

local function hex_encode(s)
  return (s:gsub(".", function(c) return string.format("%02X", string.byte(c)) end))
end

-- journald, sudo's syslog line:
--   user : TTY=pts/0 ; PWD=/home/user ; USER=root ; [ENV=A=1 B=2 ; ]COMMAND=/usr/bin/foo args...
-- COMMAND= keeps only the program (sudo escapes blanks in it, so it ends at the first space).
-- Everything after it goes: the arguments, and the ` ; EXIT=` / ` ; SIGNAL=` that
-- `log_exit_status` (off here) would add. ENV= values (`sudo VAR=value cmd`) go too.
-- Lines over sudo's syslog limit continue as `user : (command continued) <more args>`: dropped.
function sudo_command_trim(tag, timestamp, record)
  local msg = record.MESSAGE
  if record.SYSLOG_IDENTIFIER ~= "sudo" or type(msg) ~= "string" then
    return 0, timestamp, record
  end
  if msg:find(" : (command continued) ", 1, true) then
    return -1, timestamp, record
  end
  local env = msg:find("ENV=", 1, true)
  local cmd = msg:find("COMMAND=", env or 1, true)
  if cmd == nil then
    if env == nil then
      return 0, timestamp, record
    end
    record.MESSAGE = msg:sub(1, env - 1) .. "ENV=(removed)"
    return 2, timestamp, record
  end
  local program = msg:match("^%S*", cmd + 8)
  if env ~= nil and env < cmd then
    record.MESSAGE = msg:sub(1, env - 1) .. "ENV=(removed) ; COMMAND=" .. program
  else
    record.MESSAGE = msg:sub(1, cmd + 7) .. program
  end
  return 2, timestamp, record
end

-- journald's _CMDLINE: the logging process's command line. Kept whole for system services (their
-- arguments come from unit files). Trimmed to the program for processes people start: anything
-- in a login session (SSH, Tailscale SSH, Ansible; user-<uid>.slice / session-*.scope), and
-- sudo/su wherever they run.
local session_comm = { sudo = true, su = true }

function session_cmdline_trim(tag, timestamp, record)
  local cmdline = record._CMDLINE
  if type(cmdline) ~= "string" then
    return 0, timestamp, record
  end
  local slice = record._SYSTEMD_SLICE
  local unit = record._SYSTEMD_UNIT
  local in_session = (type(slice) == "string" and slice:sub(1, 5) == "user-")
    or (type(unit) == "string" and unit:match("^session%-.+%.scope$") ~= nil)
    or session_comm[record._COMM] == true
  if not in_session then
    return 0, timestamp, record
  end
  record._CMDLINE = cmdline:match("^%S*")
  return 2, timestamp, record
end

-- audit.log, sudo's own record:
--   type=USER_CMD msg=audit(...): ... msg='cwd="/home/user" cmd=<HEX> exe="/usr/bin/sudo" ...'
-- cmd= is the argv joined by spaces: hex when it has a space (any argument) or other special
-- character, else quoted (the program alone, nothing to trim). Keep the program, encoded the
-- way libaudit would encode it alone.
function audit_user_cmd_trim(tag, timestamp, record)
  local msg = record.message
  if type(msg) ~= "string" or msg:sub(1, 14) ~= "type=USER_CMD " then
    return 0, timestamp, record
  end
  local new, n = msg:gsub(" cmd=(%x+)", function(hex)
    local program = hex_decode(hex):match("^[^ ]*")
    if needs_encoding(program) then
      return " cmd=" .. hex_encode(program)
    end
    return ' cmd="' .. program .. '"'
  end, 1)
  if n == 0 then
    return 0, timestamp, record
  end
  record.message = new
  return 2, timestamp, record
end
