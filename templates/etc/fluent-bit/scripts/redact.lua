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

-- sudo's own audit record (audit.log, or the kernel's printk when auditd is down):
--   type=USER_CMD msg=audit(...): ... msg='cwd="/home/user" cmd=<HEX> exe="/usr/bin/sudo" ...'
-- cmd= is the argv joined by spaces: hex when it has a space (any argument) or other special
-- character, else quoted (the program alone, nothing to trim). Keep the program, encoded the
-- way libaudit would encode it alone. Returns nil when there is nothing to trim.
local function user_cmd_trim(msg)
  local new, n = msg:gsub(" cmd=(%x+)", function(hex)
    local program = hex_decode(hex):match("^[^ ]*")
    if needs_encoding(program) then
      return " cmd=" .. hex_encode(program)
    end
    return ' cmd="' .. program .. '"'
  end, 1)
  if n == 0 then
    return nil
  end
  return new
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

-- journald's _CMDLINE: the logging process's command line. Kept whole for system services from
-- unit files (their arguments are config). Trimmed to the program for anything a user can run or
-- trigger. All the fields used are trusted ones journald adds itself:
local user_comm = { sudo = true, su = true, pkexec = true, run0 = true }
local user_units = { ["cron.service"] = true, ["atd.service"] = true }

-- Transient units: systemd-run/run0 ones (run-*), and any other name (`systemd-run --unit=NAME`)
-- while its file exists in `dir`. Their Description= defaults to the command line.
local function transient_unit(unit, dir)
  if type(unit) ~= "string" then
    return false
  end
  if unit:match("^run%-") then
    return true
  end
  -- Unit name characters only (systemd escapes others as \xNN), so no `/` reaches the path.
  if unit:match("^[%w:_.@\\%-]+$") then
    local f = io.open(dir .. unit, "r")
    if f then
      f:close()
      return true
    end
  end
  return false
end

-- `prefix` is "_" for the logging process, "OBJECT_" for the process a privileged one logs about
-- (journald adds the same fields for it, e.g. systemd-coredump's crashed process).
local function user_triggered(record, prefix)
  -- A login UID: set at login (SSH, Tailscale SSH, Ansible) and by cron's pam_loginuid, kept across
  -- sudo/su and by every child. journald only adds the field when it is set.
  if record[prefix .. "AUDIT_LOGINUID"] ~= nil then
    return true
  end
  -- Login sessions and user units (systemd --user), in case the login UID is missing.
  local slice = record[prefix .. "SYSTEMD_SLICE"]
  if type(slice) == "string" and slice:sub(1, 5) == "user-" then
    return true
  end
  if user_comm[record[prefix .. "COMM"]] then
    return true
  end
  local unit = record[prefix .. "SYSTEMD_UNIT"]
  if type(unit) ~= "string" then
    return false
  end
  -- Jobs from crontabs and `at`, and transient units. PID 1 starts those, so they have no login UID.
  if user_units[unit] or unit:match("^session%-.+%.scope$") then
    return true
  end
  return transient_unit(unit, "/run/systemd/transient/")
end

-- systemd-coredump's own copies of the crashed process's command line and environment.
local coredump_drop = { "COREDUMP_CMDLINE", "COREDUMP_ENVIRON" }

function session_cmdline_trim(tag, timestamp, record)
  local changed = false
  for _, key in ipairs(coredump_drop) do
    if record[key] ~= nil then
      record[key] = nil
      changed = true
    end
  end
  for _, prefix in ipairs({ "_", "OBJECT_" }) do
    local key = prefix .. "CMDLINE"
    local cmdline = record[key]
    if type(cmdline) == "string" and user_triggered(record, prefix) then
      record[key] = cmdline:match("^%S*")
      changed = true
    end
  end
  if changed then
    return 2, timestamp, record
  end
  return 0, timestamp, record
end

local function first_word(s)
  return s:match("^%S*")
end

-- Ansible modules log their arguments over syslog as `Invoked with k=v ...` (ident ansible-<module>,
-- module_utils/basic.py _log_invocation; no_log values are masked, the rest is not).
local function ansible_trim(record, msg)
  if msg:sub(1, 13) == "Invoked with " then
    return "Invoked"
  end
end

-- cron: `(user) CMD (<command line>)`, and `(user) END (<command line>)` with Debian's -L 2
-- (do_command.c + debian/patches/features/Selective-logging.patch).
local function cron_trim(record, msg)
  local head, verb, cmd = msg:match("^(%(.-%) (%u+) %()(.*)%)$")
  if verb == "CMD" or verb == "END" then
    return head .. first_word(cmd) .. ")"
  end
end

-- tailscaled SSH: `starting [non-]pty command…: [/usr/sbin/tailscaled be-child ssh … --cmd=<remote
-- command>]` (ssh/tailssh/incubator.go). --cmd= is the last argument.
local function tailscaled_trim(record, msg)
  local head, cmd = msg:match("^(.-command.-: %[.* %-%-cmd=)(.*)%]$")
  if head then
    return head .. first_word(cmd) .. "]"
  end
end

-- polkitd: subjects and callers are logged with their command line in brackets
-- (polkitbackendinteractiveauthority.c, polkit 124). The command line can hold `]`, so match each
-- known format's fixed text after it.
local polkit_formats = {
  -- "<result> action X for S [cmd] owned by U (check requested by C [cmd])"
  "^(.- for %S+ %[)(.*)(%] owned by .- %(check requested by %S+ %[)(.*)(%]%))$",
  -- "Operator of … for S [cmd] (owned by U)"
  "^(.- for %S+ %[)(.*)(%] %(owned by .*)$",
  -- "[Un]registered Authentication Agent for S (system bus name N [cmd], object path P, locale L)"
  "^(.-Authentication Agent for .- %(system bus name %S+ %[)(.*)(%], object path .*)$",
}

local function polkitd_trim(record, msg)
  for _, pattern in ipairs(polkit_formats) do
    local a, cmd1, b, cmd2, c = msg:match(pattern)
    if a then
      if c then
        return a .. first_word(cmd1) .. b .. first_word(cmd2) .. c
      end
      return a .. first_word(cmd1) .. b
    end
  end
end

-- pkexec: `<user>: <what> [USER=u] [TTY=t] [CWD=d] [COMMAND=<command line>]` (pkexec.c).
local function pkexec_trim(record, msg)
  local head, cmd = msg:match("^(.* %[COMMAND=)(.*)%]$")
  if head then
    return head .. first_word(cmd) .. "]"
  end
end

-- PID 1 and user managers: `<verb> <unit> - <Description>`. A transient unit's Description defaults
-- to its command line (systemd-run's run.c), so cut it after the unit name. UNIT is set by PID 1,
-- USER_UNIT by a user manager (running as _UID, transient files in its runtime dir).
local function manager_trim(record, msg)
  local unit, dir = record.UNIT, "/run/systemd/transient/"
  if unit == nil and record.USER_UNIT ~= nil and record._UID ~= nil then
    unit, dir = record.USER_UNIT, "/run/user/" .. tostring(record._UID) .. "/systemd/transient/"
  end
  if not transient_unit(unit, dir) then
    return nil
  end
  local pos = msg:find(" " .. unit .. " - ", 1, true)
  if pos then
    return msg:sub(1, pos + #unit)
  end
end

-- With auditd down, the kernel prints audit records itself (kernel/audit.c kauditd_printk_skb):
-- `audit: type=<number> audit(...): ...`. Same rules as audit.log: EXECVE (1309) and PROCTITLE
-- (1327) dropped, USER_CMD (1123) cmd= trimmed.
local function kernel_audit_trim(record, msg)
  local kind = msg:match("^audit: type=(%d+) ")
  if kind == "1309" or kind == "1327" then
    return false
  end
  if kind == "1123" then
    return user_cmd_trim(msg)
  end
end

-- Each trim returns the new message, nil to keep it, or false to drop the record.
local ident_trims = {
  CRON = cron_trim,
  cron = cron_trim,
  polkitd = polkitd_trim,
  pkexec = pkexec_trim,
}

local function journal_trimmer(record)
  local ident = record.SYSLOG_IDENTIFIER
  if type(ident) == "string" then
    if ident_trims[ident] then
      return ident_trims[ident]
    end
    if ident:sub(1, 8) == "ansible-" then
      return ansible_trim
    end
  end
  local unit = record._SYSTEMD_UNIT
  if unit == "tailscaled.service" then
    return tailscaled_trim
  end
  if unit == "polkit.service" then
    return polkitd_trim
  end
  if record._TRANSPORT == "kernel" then
    return kernel_audit_trim
  end
  if record.UNIT ~= nil or record.USER_UNIT ~= nil then
    return manager_trim
  end
  return nil
end

-- Other journald messages that carry a command line: trimmed to the program, see the functions above.
function journal_message_trim(tag, timestamp, record)
  local msg = record.MESSAGE
  if type(msg) ~= "string" then
    return 0, timestamp, record
  end
  local trim = journal_trimmer(record)
  if trim == nil then
    return 0, timestamp, record
  end
  local new = trim(record, msg)
  if new == false then
    return -1, timestamp, record
  end
  if new == nil or new == msg then
    return 0, timestamp, record
  end
  record.MESSAGE = new
  return 2, timestamp, record
end

-- audit.log lines start with `type=NAME`, after `node=<name> ` when auditd's name_format is set.
function audit_user_cmd_trim(tag, timestamp, record)
  local msg = record.message
  if type(msg) ~= "string" then
    return 0, timestamp, record
  end
  local body = msg:match("^node=%S+ (.*)$") or msg
  if body:sub(1, 14) ~= "type=USER_CMD " then
    return 0, timestamp, record
  end
  local new = user_cmd_trim(msg)
  if new == nil then
    return 0, timestamp, record
  end
  record.message = new
  return 2, timestamp, record
end
