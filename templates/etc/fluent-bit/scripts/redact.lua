-- {{ ansible_managed }}
--
-- Keep command arguments (which can hold passwords and tokens) out of the shipped logs: only the
-- program is kept. Best effort. The record formats are from sudo's lib/eventlog/eventlog.c and
-- libaudit's audit_log_user_command(). The one exception is the audit EXECVE records, which go to
-- their own data stream with the arguments redacted (see execve_args / redact_args).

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
-- COMMAND= keeps only the program (sudo escapes blanks in it as #040, so it ends at the first
-- space). Everything after it goes: the arguments, and the ` ; EXIT=` / ` ; SIGNAL=` that
-- `log_exit_status` (off here) would add. ENV= values (`sudo VAR=value cmd`) go too.
-- Lines over sudo's syslog limit continue as `user : (command continued) <more args>`: dropped.
-- Fields are joined by ` ; ` (new_logline), so ENV= and COMMAND= only count at a field start:
-- a value or an argument can hold `ENV=` / `COMMAND=` too. ENV= is the field before COMMAND=,
-- so an `ENV=` after COMMAND= is an argument. ENV= values escape only control characters, so
-- one can hold a whole ` ; COMMAND=`: if a second one follows, the program is not known.
function sudo_command_trim(tag, timestamp, record)
  local msg = record.MESSAGE
  if record.SYSLOG_IDENTIFIER ~= "sudo" or type(msg) ~= "string" then
    return 0, timestamp, record
  end
  if msg:find(" : (command continued) ", 1, true) then
    return -1, timestamp, record
  end
  -- Each points at the `;` (or `:` after the user) before the field's name.
  local cmd = msg:find(" [:;] COMMAND=")
  local env = msg:find(" [:;] ENV=")
  if env ~= nil and cmd ~= nil and env > cmd then
    env = nil
  end
  if cmd == nil then
    if env == nil then
      return 0, timestamp, record
    end
    record.MESSAGE = msg:sub(1, env + 2) .. "ENV=(removed)"
    return 2, timestamp, record
  end
  local program = msg:match("^%S*", cmd + 11)
  if env == nil then
    record.MESSAGE = msg:sub(1, cmd + 10) .. program
    return 2, timestamp, record
  end
  if msg:find(" [:;] COMMAND=", cmd + 1) then
    program = "(unknown)"
  end
  record.MESSAGE = msg:sub(1, env + 2) .. "ENV=(removed) ; COMMAND=" .. program
  return 2, timestamp, record
end

-- journald's _CMDLINE: the logging process's command line. Kept whole for system services from
-- unit files (their arguments are config). Trimmed to the program for anything a user can run or
-- trigger. All the fields used are trusted ones journald adds itself:
local user_comm = { sudo = true, su = true, pkexec = true, run0 = true }
local user_units = { ["cron.service"] = true, ["atd.service"] = true }

-- Unit files that only root installs: packages (/usr/lib) and the admin or Ansible (/etc). Not
-- /run (transient units from systemd-run/run0, generators, runtime units) and not home dirs.
-- Noble is merged-/usr, so /lib/systemd is the same directory and not on systemd's search path.
local system_unit_dirs = { "/etc/systemd/system/", "/usr/lib/systemd/system/" }
local user_unit_dirs = { "/etc/systemd/user/", "/usr/lib/systemd/user/" }

local unit_types = {
  service = true, socket = true, target = true, device = true, mount = true, automount = true,
  swap = true, timer = true, path = true, slice = true, scope = true,
}

local function file_exists(path)
  local f = io.open(path, "r")
  if f then
    f:close()
    return true
  end
  return false
end

-- Whether `unit` (or its template, `foo@.service` for `foo@bar.service`) has a unit file in one of
-- `dirs`. Fails closed: everything else counts as something a user could have started, since a
-- transient unit (`systemd-run --unit=NAME`) can take almost any name and its Description=
-- defaults to the command line. The unit's files are checked when fluent-bit reads the record,
-- which can be long after the unit ran (backlog, reboot), so a transient unit's own file in /run
-- may be gone by then: it can't be the test. systemd refuses a transient unit whose name (or
-- template) already has a unit file (unit_is_pristine), so a name with a file here is not one.
local function persistent_unit(unit, dirs)
  -- Unit name characters only (systemd escapes others as \xNN), so no `/` reaches the path, and a
  -- unit type suffix, so no directory (`foo.service.d`, `multi-user.target.wants`) counts.
  if type(unit) ~= "string" or not unit:match("^[%w:_.@\\%-]+$")
      or not unit_types[unit:match("%.(%a+)$")] then
    return false
  end
  local template
  local prefix, suffix = unit:match("^([^@]*@).*(%.%a+)$")
  if prefix then
    template = prefix .. suffix
  end
  for _, dir in ipairs(dirs) do
    if file_exists(dir .. unit) or (template and file_exists(dir .. template)) then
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
  return not persistent_unit(unit, system_unit_dirs)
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
-- module_utils/basic.py _log_invocation; no_log values are masked, the rest is not). The module name
-- (the ident without `ansible-`) stays in the message so the line reads on its own.
local function ansible_trim(record, msg)
  if msg:sub(1, 13) == "Invoked with " then
    return "Invoked " .. record.SYSLOG_IDENTIFIER:sub(9) .. " (arguments removed)"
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
-- to its command line (systemd-run's run.c), so cut it after the unit name unless the unit has a
-- unit file (see persistent_unit). UNIT is set by PID 1, USER_UNIT by a user manager.
local function manager_trim(record, msg)
  local unit, dirs = record.UNIT, system_unit_dirs
  if unit == nil then
    unit, dirs = record.USER_UNIT, user_unit_dirs
  end
  if type(unit) ~= "string" or persistent_unit(unit, dirs) then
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

-- journald fields → ECS. Names follow Filebeat's journald input
-- (filebeat/input/journald/pkg/journalfield/default.go and conv.go), except:
--   * process and user fields go straight to ECS process.* / user.* (Filebeat copies them there
--     too), with audit_parse's names: user.id = _UID, user.audit.id = _AUDIT_LOGINUID;
--   * PRIORITY (the syslog severity) → log.syslog.severity.code, plus its name in log.level. ECS's
--     log.syslog.priority, where Filebeat puts it, is facility * 8 + severity;
--   * _BOOT_ID → host.boot.id (ECS).
-- An allowlist: a journal field not named here is dropped (CODE_*, _CAP_EFFECTIVE, timers, cgroup,
-- journald's disk stats, ...). Runs after the trims above, which read the raw names.
local JOURNALD_FIELDS = {
  MESSAGE = "message",
  MESSAGE_ID = "message_id",
  PRIORITY = "log.syslog.severity.code",
  SYSLOG_FACILITY = "log.syslog.facility.code",
  SYSLOG_IDENTIFIER = "log.syslog.appname",
  _TRANSPORT = "systemd.transport",
  _SYSTEMD_UNIT = "systemd.unit",
  _SYSTEMD_USER_UNIT = "systemd.user_unit",
  _SYSTEMD_SLICE = "systemd.slice",
  _SYSTEMD_USER_SLICE = "systemd.user_slice",
  _SYSTEMD_SESSION = "systemd.session",
  _SYSTEMD_OWNER_UID = "systemd.owner_uid",
  _PID = "process.pid",
  _COMM = "process.name",
  _EXE = "process.executable",
  _CMDLINE = "process.command_line",
  _UID = "user.id",
  _GID = "user.group.id",
  _AUDIT_LOGINUID = "user.audit.id",
  _AUDIT_SESSION = "journald.audit.session",
  _BOOT_ID = "host.boot.id",
  _MACHINE_ID = "host.id",
  UNIT = "journald.unit",
  COREDUMP_UNIT = "journald.coredump.unit",
  COREDUMP_USER_UNIT = "journald.coredump.user_unit",
  _KERNEL_DEVICE = "journald.kernel.device",
  _KERNEL_SUBSYSTEM = "journald.kernel.subsystem",
  _UDEV_DEVNODE = "journald.kernel.device_node_path",
  _UDEV_SYSNAME = "journald.kernel.device_name",
  _UDEV_DEVLINK = "journald.kernel.device_symlinks",
  -- The process a privileged one logs about (e.g. systemd-coredump's crashed process).
  OBJECT_PID = "journald.object.pid",
  OBJECT_UID = "journald.object.uid",
  OBJECT_GID = "journald.object.gid",
  OBJECT_COMM = "journald.object.process.name",
  OBJECT_EXE = "journald.object.process.executable",
  OBJECT_CMDLINE = "journald.object.process.command_line",
  OBJECT_AUDIT_LOGINUID = "journald.object.audit.login_uid",
  OBJECT_AUDIT_SESSION = "journald.object.audit.session",
  OBJECT_SYSTEMD_UNIT = "journald.object.systemd.unit",
  OBJECT_SYSTEMD_USER_UNIT = "journald.object.systemd.user_unit",
  OBJECT_SYSTEMD_SESSION = "journald.object.systemd.session",
  OBJECT_SYSTEMD_OWNER_UID = "journald.object.systemd.owner_uid",
}

-- Numbers in ES (the rest stay strings, as audit_parse leaves user.id).
local JOURNALD_INTEGERS = {
  PRIORITY = true, SYSLOG_FACILITY = true, _PID = true, OBJECT_PID = true,
}

-- Fields Filebeat doesn't translate, kept as it keeps them: journald.custom.<name in lower case>
-- (conv.go also drops a leading _; none of these has one). PID 1's unit and job results (why a
-- unit failed or restarted) and logind's session fields.
local JOURNALD_CUSTOM = {
  USER_UNIT = true, JOB_TYPE = true, JOB_RESULT = true, UNIT_RESULT = true, EXIT_CODE = true,
  EXIT_STATUS = true, N_RESTARTS = true, SESSION_ID = true, USER_ID = true, LEADER = true,
}

-- syslog severities, lower case (journald's PRIORITY is 0-7).
local SYSLOG_LEVELS = {
  [0] = "emergency", "alert", "critical", "error", "warning", "notice", "info", "debug",
}

-- Sets `value` at the dotted `path` in `t`, creating the tables on the way.
local function put_path(t, path, value)
  local keys = {}
  for k in path:gmatch("[^.]+") do
    keys[#keys + 1] = k
  end
  for i = 1, #keys - 1 do
    if type(t[keys[i]]) ~= "table" then
      t[keys[i]] = {}
    end
    t = t[keys[i]]
  end
  t[keys[#keys]] = value
end

-- sudo's log line (already trimmed by sudo_command_trim), parsed like Elastic's system.auth
-- pipeline (integrations packages/system/data_stream/auth/elasticsearch/ingest_pipeline/
-- message.yml): `%8s : [error ;] [HOST= ;] [TTY= ;] [CHROOT= ;] PWD= ; USER= ; [GROUP= ;] [TSID= ;]
-- [ENV= ;] COMMAND=` → user.name (who ran sudo), system.auth.sudo.<key in lower case> (USER = the
-- target user), system.auth.sudo.error for the free text before the keys (e.g. `3 incorrect
-- password attempts`). EXIT=/SIGNAL= never get here (the trim drops everything after the program).
-- A segment that isn't `KEY=` continues the value before it (a value can hold ` ; `). The message
-- gets the `sudo: ` prefix auth.log had and loses sudo's padding of the user name. Lines that
-- aren't a command line (pam_unix, ...) are left alone.
local SUDO_KEYS = {
  HOST = true, TTY = true, CHROOT = true, PWD = true, USER = true, GROUP = true, TSID = true,
  ENV = true, COMMAND = true,
}

local function sudo_fields(out, msg)
  local user, rest = msg:match("^%s*(%S+) : (.*)$")
  if user == nil then
    return
  end
  local fields, last, error_text = {}, nil, nil
  for segment in (rest .. " ; "):gmatch("(.-) ; ") do
    local key, value = segment:match("^(%u+)=(.*)$")
    if key ~= nil and SUDO_KEYS[key] and fields[key] == nil then
      fields[key] = value
      last = key
    elseif last ~= nil then
      fields[last] = fields[last] .. " ; " .. segment
    elseif error_text == nil then
      error_text = segment
    else
      error_text = error_text .. " ; " .. segment
    end
  end
  if fields.COMMAND == nil and fields.PWD == nil then
    return
  end
  put_path(out, "user.name", user)
  for key, value in pairs(fields) do
    put_path(out, "system.auth.sudo." .. key:lower(), value)
  end
  if error_text ~= nil then
    put_path(out, "system.auth.sudo.error", error_text)
  end
  if fields.COMMAND ~= nil then
    put_path(out, "event.category", { "process" })
    put_path(out, "event.type", { "start" })
  end
  out.message = "sudo: " .. msg:gsub("^%s+", "")
end

-- pam_unix session lines, any PAM service (pam_unix.so pam_unix_sess.c):
--   pam_unix(<service>:session): session opened for user <user>[(uid=<uid>)] by <login>[(uid=<uid>)]
--   pam_unix(<service>:session): session closed for user <user>
-- Classified like Elastic's system.auth pipeline (message.yml, grok-pam-users/-category and the
-- session processors): event.category session, event.action logged-on/logged-off, event.type
-- start/end, event.outcome success. Users:
--   * by <login>: who opened it → user.name (+ its uid → user.id when the record has none);
--     <user> → user.effective.name / .id (sudo -i, su -l: `root ... by ubuntu`).
--   * by (uid=N) with no login name, from sudo/su/runuser/polkit: <user> is only the effective user.
--   * opened by a daemon for <user>: `by (uid=N)` from another service with N = 0 or N = <user>'s
--     uid, or `by <user>(uid=N)` with N not <user>'s uid (pam_unix >= 1.5.3 logs the login name
--     pam_loginuid set: sshd, login, systemd-user on Noble). <user> → user.name and
--     user.effective.name, user.id = <user>'s uid, the daemon's uid → process.real_user.id; when journald's user.id was the daemon's uid,
--     its group goes to process.real_group.id.
--   * closed: <user> → user.name.
-- Elastic's user.effective.* from the journald input (login uid ≠ process uid) doesn't apply here:
-- our user.id is _UID and the login uid is user.audit.id.
local PAM_SWITCH_SERVICES = {
  sudo = true, ["sudo-i"] = true, su = true, ["su-l"] = true, runuser = true, ["runuser-l"] = true,
  ["polkit-1"] = true,
}

-- `name(uid=N)`, `name(uid=getpwnam error)`, `name`, with optional quotes; `(uid=N)` alone = empty name.
local function pam_account(s)
  local name, uid = s:match("^['\"]?(.-)['\"]?%(uid=(.-)%)%s*$")
  if name == nil then
    name = s:match("^['\"]?(.-)['\"]?%s*$")
  end
  if uid ~= nil and not uid:match("^%d+$") then
    uid = nil
  end
  return name, uid
end

local function pam_session_fields(out, msg)
  local service, state, rest =
    msg:match("^pam_unix%(([^:()%s]+):session%):%s+session%s+(%a+)%s+for%s+user%s+(.*)$")
  if service == nil or (state ~= "opened" and state ~= "closed") then
    return
  end
  local for_part, by_part = rest:match("^(.-)%s+by%s+(.*)$")
  if for_part == nil then
    for_part = rest
  end
  local foruser, foruid = pam_account(for_part)
  local byuser, byuid
  if by_part ~= nil then
    byuser, byuid = pam_account(by_part)
  end

  put_path(out, "event.category", { "session" })
  put_path(out, "event.outcome", "success")
  if state == "closed" then
    put_path(out, "event.action", "logged-off")
    put_path(out, "event.type", { "end" })
    if foruser ~= nil and foruser ~= "" then
      put_path(out, "user.name", foruser)
    end
    return
  end
  put_path(out, "event.action", "logged-on")
  put_path(out, "event.type", { "start" })

  out.user = out.user or {}
  local user = out.user
  local daemon = byuid ~= nil and (
    (byuser == "" and (byuid == foruid or (byuid == "0" and not PAM_SWITCH_SERVICES[service]))) or
    (byuser ~= nil and byuser ~= "" and byuser == foruser and foruid ~= nil and byuid ~= foruid))

  if daemon then
    local id_was_daemon = user.id ~= nil and tostring(user.id) == byuid
    if foruid ~= nil then
      user.id = foruid
    end
    if id_was_daemon and user.group ~= nil and user.group.id ~= nil then
      put_path(out, "process.real_group.id", user.group.id)
      user.group.id = nil
      if next(user.group) == nil then
        user.group = nil
      end
    end
    if id_was_daemon and foruid == nil then
      user.id = nil
    end
    put_path(out, "process.real_user.id", byuid)
    user.name = foruser
    put_path(out, "user.effective.name", foruser)
  else
    if byuser ~= nil and byuser ~= "" then
      user.name = byuser
      put_path(out, "user.effective.name", foruser)
    elseif byuser == "" then
      put_path(out, "user.effective.name", foruser)
    else
      user.name = foruser
    end
    if byuid ~= nil and user.id == nil then
      user.id = byuid
    end
  end
  if foruid ~= nil then
    put_path(out, "user.effective.id", foruid)
  end
  if next(user) == nil then
    out.user = nil
  end
end

-- service.name: the unit, else the syslog identifier (processes outside a unit), else `kernel` for
-- kernel messages (no unit; boot alone writes ~1000).
function journald_ecs(tag, timestamp, record)
  local out = {}
  local service = record._SYSTEMD_UNIT or record.SYSLOG_IDENTIFIER
  if service == nil and record._TRANSPORT == "kernel" then
    service = "kernel"
  end
  -- Journal field names are upper case; anything else was set by a filter (host.name) and is
  -- kept. Copied first, so the journal's host.* fields go into the same `host` table.
  for key, value in pairs(record) do
    if type(key) ~= "string" or not key:match("^[A-Z0-9_]+$") then
      out[key] = value
    end
  end
  for key, value in pairs(record) do
    if JOURNALD_FIELDS[key] then
      if JOURNALD_INTEGERS[key] then
        value = tonumber(value) or value
      end
      put_path(out, JOURNALD_FIELDS[key], value)
    elseif JOURNALD_CUSTOM[key] then
      put_path(out, "journald.custom." .. key:lower(), value)
    end
  end
  if service ~= nil then
    out.service = { name = service }
  end
  local level = SYSLOG_LEVELS[tonumber(record.PRIORITY)]
  if level then
    put_path(out, "log.level", level)
  end
  if type(record.MESSAGE) == "string" then
    if record.SYSLOG_IDENTIFIER == "sudo" then
      sudo_fields(out, record.MESSAGE)
    end
    if record.MESSAGE:sub(1, 9) == "pam_unix(" then
      pam_session_fields(out, record.MESSAGE)
    end
  end
  return 2, timestamp, out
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

-- audit.log lines → one doc per record, with the field names of Elastic's auditd integration
-- (packages/auditd 3.27.1, data_stream/log/elasticsearch/ingest_pipeline/{raw,default}.yml):
-- every key=value under auditd.log, plus a small ECS core. `message` keeps the whole line.
-- Records of one event share auditd.log.sequence; they aren't merged (each line stands alone).

-- Keys whose value the kernel or libaudit hex-encodes when it holds special characters
-- (Elastic's possibleHexKeys).
local audit_hex_keys = {}
for _, k in ipairs({ "exe", "cmd", "data", "path", "comm", "file", "name", "watch", "cwd", "acct",
  "dir", "vm", "old-chardev", "new-chardev", "old-disk", "new-disk", "old-fs", "new-fs", "old-net",
  "new-net", "device", "cgroup", "apparmor", "operation", "denied_mask", "info", "profile",
  "requested_mask", "old-rng", "new-rng", "ocomm", "grp", "new_group", "invalid_context", "sw",
  "root_dir", "proctitle" }) do
  audit_hex_keys[k] = true
end

local audit_bool_keys = { success = true, key_enforce = true }

-- Elastic's convert processors (to long).
local audit_long_keys = { sequence = true, lport = true, rport = true, entries = true,
  dst_prefixlen = true, ksize = true, size = true, src_prefixlen = true }

local audit_renames = { ["old-auid"] = "old_auid", ["old-ses"] = "old_ses" }

-- Control characters as ^X, like Elastic (NUL → ^@, DEL → ^?).
local function caret(s)
  return (s:gsub("[%z\1-\31\127]", function(c)
    local b = c:byte()
    return "^" .. string.char(b == 127 and 63 or b + 64)
  end))
end

local function audit_value(key, value, quoted, execve)
  -- EXECVE arguments (aN=, and aN_len= / aN[i]= for long ones) are taken as they are, empty and "?"
  -- included, so execve_args sees every one. An unquoted aN is always hex (kernel/auditsc.c).
  -- (SYSCALL's a0..a3 are register values in hex: left as they are, below.)
  if execve and key:match("^a%d") then
    if not quoted and key:match("^a%d+$") and #value % 2 == 0 and value:match("^%x+$") then
      return hex_decode(value)
    end
    return value
  end
  if value == "?" or value == "(null)" or value == "" then
    return nil
  end
  -- An untrusted string is either quoted or hex; hex only when it needed encoding, so a hex-looking
  -- value whose decoding wouldn't have needed it is left as it is.
  if not quoted and audit_hex_keys[key] and #value % 2 == 0 and value:match("^%x+$") then
    local decoded = hex_decode(value)
    if needs_encoding(decoded) then
      value = caret(decoded)
    end
  end
  if audit_bool_keys[key] then
    local v = value:lower()
    return v == "yes" or v == "true" or v == "1"
  end
  if audit_long_keys[key] then
    return tonumber(value) or value
  end
  if key == "arch" and value == "c000003e" then
    return "x86_64"
  end
  return value
end

local function audit_add(out, key, value)
  key = audit_renames[key] or key
  local old = out[key]
  if old == nil then
    out[key] = value
  elseif type(old) == "table" then
    table.insert(old, value)
  else
    out[key] = { old, value }
  end
end

-- key=value pairs, values bare, "double-quoted", 'single-quoted' (msg='...' of userspace records:
-- its pairs are read into the same table) or { ... } (ENRICHED SADDR={ ... }, likewise). Anything
-- else (`avc:`, `denied`, `user`) is skipped. `execve`: the line is an EXECVE record.
local function audit_kv(s, out, execve)
  local i, n = 1, #s
  while true do
    i = s:find("%S", i)
    if i == nil then
      return
    end
    local _, ke, key = s:find("^([%w_%-]+%[?%d*%]?)=", i)
    if key == nil then
      i = s:find("%s", i) or n + 1
    else
      local pos = ke + 1
      local c = s:sub(pos, pos)
      local close = { ["'"] = "'", ['"'] = '"', ["{"] = "}" }
      if close[c] then
        local stop = s:find(close[c], pos + 1, true) or n + 1
        local inner = s:sub(pos + 1, stop - 1)
        if c == "{" then
          out.original_field = key:lower()
          audit_kv(inner, out, execve)
        elseif c == "'" and key == "msg" then
          audit_kv(inner, out, execve)
        else
          local v = audit_value(key, inner, true, execve)
          if v ~= nil then
            audit_add(out, key, v)
          end
        end
        i = stop + 1
      else
        local raw = s:match("^%S*", pos)
        local v = audit_value(key, raw, false, execve)
        if v ~= nil then
          audit_add(out, key, v)
        end
        i = pos + #raw
      end
    end
  end
end

-- Removes `key` from `log` and returns its value.
local function audit_take(log, key)
  local v = log[key]
  log[key] = nil
  return v
end

-- ENRICHED names, skipping the placeholders.
local function audit_name(v)
  if v == "unset" or v == "?" then
    return nil
  end
  return v
end

-- Sets only the non-nil values; returns nil for an empty table, so no `{}` reaches ES (it would be
-- packed as an empty array).
local function compact(t)
  local out = nil
  for k, v in pairs(t) do
    if v ~= nil then
      out = out or {}
      out[k] = v
    end
  end
  return out
end

local function audit_outcome(res)
  if res == nil then
    return nil
  end
  if res == "1" or res == "success" then
    return "success"
  end
  if res == "0" or res == "failed" then
    return "failure"
  end
  return "unknown"
end

-- EXECVE arguments → process.args, redacted. Best effort: a secret in a form not listed here (e.g.
-- `mysql -pfoo`) still ships, to the commands stream only.
local REDACTED = "(redacted)"
local TOO_LONG = "(too long)"

-- Names (flags, key=value keys, headers) whose value is a secret, matched as substrings of the
-- lowercased name (so `--db-password`, `X-Vault-Token`, `Authorization`; `--author` too).
local secret_words = { "pass", "pwd", "token", "secret", "apikey", "api-key", "api_key", "credential",
  "auth", "cookie" }

local function secret_name(name)
  local lower = name:lower()
  for _, word in ipairs(secret_words) do
    if lower:find(word, 1, true) then
      return true
    end
  end
  return false
end

-- `name=value` and `name: value` (also `"name": "value"`, JSON) anywhere in an argument, e.g.
-- `--password=x`, `token=x&a=b`, `-H 'Authorization: Bearer x'`, `sh -c "X_TOKEN=x cmd"`. A quoted
-- value ends at its closing quote; else an `=` value ends at a blank, `&`, `;` or quote, and a `:`
-- value (a header's has blanks) at a quote or the end.
local function redact_pairs(s)
  local out, pos = {}, 1
  while true do
    local _, ne, name, sep = s:find("([%w_%.%-]+)\"?%s*([=:])", pos)
    if ne == nil then
      break
    end
    local vs = ne + 1
    if sep == ":" then
      vs = s:find("[^ \t]", vs) or #s + 1
    end
    local ve
    if not secret_name(name) or (sep == ":" and s:sub(ne + 1, ne + 2) == "//") then
      ve = nil
    else
      local q = s:sub(vs, vs)
      if q == "'" or q == '"' then
        vs = vs + 1
        ve = (s:find(q, vs, true) or #s + 1) - 1
      elseif sep == "=" then
        ve = (s:find("[%s&;'\"]", vs) or #s + 1) - 1
      else
        ve = (s:find("['\"]", vs) or #s + 1) - 1
      end
    end
    if ve ~= nil and ve >= vs then
      table.insert(out, s:sub(pos, vs - 1) .. REDACTED)
      pos = ve + 1
    else
      table.insert(out, s:sub(pos, ne))
      pos = ne + 1
    end
  end
  table.insert(out, s:sub(pos))
  return table.concat(out)
end

local function legacy_token(prefix, rest)
  -- OpenBao legacy service/batch/recovery tokens: `s.` / `b.` / `r.` + 24 characters.
  if #rest >= 24 then
    return prefix .. REDACTED
  end
end

-- Token shapes, wherever they are: OpenBao (sdk/helper/consts/token_consts.go), GitHub, Tailscale
-- auth keys, JWTs. The prefix is kept, to show what kind it was.
local token_shapes = {
  { "(hv[sbr]%.)[%w_%-]+", "%1" .. REDACTED },
  { "%f[%w]([sbr]%.)(%w+)", legacy_token },
  { "(github_pat_)[%w_]+", "%1" .. REDACTED },
  { "%f[%w](gh[pousr]_)%w+", "%1" .. REDACTED },
  { "(tskey%-)[%w%-]+", "%1" .. REDACTED },
  { "eyJ[%w_%-]*%.[%w_%-]+%.[%w_%-]*", REDACTED },
}

local function redact_arg(s)
  -- URL credentials: scheme://user:password@host.
  s = s:gsub("(%a[%w+%.%-]*://[^/@%s:]*):[^@/%s]*@", "%1:" .. REDACTED .. "@")
  -- curl's attached forms: --user=u:p, --proxy-user=u:p, -uu:p, -Uu:p.
  s = s:gsub("^(%-%-[%w%-]*user=[^:]*:).+$", "%1" .. REDACTED)
  s = s:gsub("^(%-[uU][^:]+:).+$", "%1" .. REDACTED)
  s = redact_pairs(s)
  for _, shape in ipairs(token_shapes) do
    s = s:gsub(shape[1], shape[2])
  end
  return s
end

-- curl and friends: `-u user:password` keeps the user.
local user_flags = { ["-u"] = true, ["-U"] = true, ["--user"] = true, ["--proxy-user"] = true }

local function redact_args(args)
  local out = {}
  local i = 1
  while i <= #args do
    local arg = args[i]
    table.insert(out, redact_arg(arg))
    local nxt = args[i + 1]
    if nxt ~= nil then
      local flag = arg:match("^%-%-?([%w_%.%-]+)$")
      if user_flags[arg] and nxt:find(":", 1, true) then
        table.insert(out, nxt:match("^[^:]*:") .. REDACTED)
        i = i + 1
      elseif flag and secret_name(flag) and nxt:sub(1, 1) ~= "-" then
        -- `--password x`: the next argument is the value (unless it is another flag, as after
        -- `--password-stdin`).
        table.insert(out, REDACTED)
        i = i + 1
      end
    end
    i = i + 1
  end
  return out
end

-- Takes the aN= / aN_len= / aN[i]= keys out of `log` and returns the arguments in order, or nil if
-- there are none. A record holds a slice of the arguments (a long argv spans several EXECVE records
-- of one event, argc only in the first); a hole is an argument this slice skipped, so "". An
-- argument over the kernel's 7,500-byte limit comes in hex pieces, possibly across records: it is
-- never shipped (a secret could straddle two pieces). Gap: a `--password` at the end of one record
-- whose value starts the next one ships that value (only past ~7.5 KB of arguments).
local function execve_args(log)
  local args, first, last = {}, nil, nil
  for key, value in pairs(log) do
    local n, piece = key:match("^a(%d+)(.*)$")
    if n and (piece == "" or piece == "_len" or piece:match("^%[%d+%]$")) then
      n = tonumber(n)
      if piece == "" then
        args[n] = args[n] or value
      else
        args[n] = TOO_LONG
      end
      log[key] = nil
      first = math.min(first or n, n)
      last = math.max(last or n, n)
    end
  end
  if first == nil then
    return nil
  end
  local list = {}
  for n = first, last do
    table.insert(list, args[n] or "")
  end
  return list
end

function audit_parse(tag, timestamp, record)
  local msg = record.message
  if type(msg) ~= "string" then
    return 0, timestamp, record
  end
  local node, body = msg:match("^node=(%S+) (.*)$")
  body = body or msg
  local rtype, epoch, seq, rest = body:match("^type=(%S+) msg=audit%((%d+%.?%d*):(%d+)%):%s*(.*)$")
  if rtype == nil then
    -- An EXECVE line that doesn't parse would ship its arguments whole: drop it.
    if body:match("^type=EXECVE%s") then
      return -1, timestamp, record
    end
    return 0, timestamp, record
  end
  -- ENRICHED: the resolved names follow a \x1d (never inside a value: both encode control chars).
  local log = {}
  audit_kv((rest:gsub("\29", " ")), log, rtype == "EXECVE")
  log.record_type = rtype
  log.sequence = tonumber(seq)
  log.node = node

  local uid, auid = audit_take(log, "uid"), audit_take(log, "auid")
  local user = compact({ id = uid, name = audit_name(log.UID) })
  local audit_user = compact({ id = auid, name = audit_name(log.AUID) })
  if audit_user then
    user = user or {}
    user.audit = audit_user
  end
  local pid, ppid = audit_take(log, "pid"), audit_take(log, "ppid")
  local parent = compact({ pid = tonumber(ppid) or ppid })
  local process = compact({
    pid = tonumber(pid) or pid,
    parent = parent,
    executable = audit_take(log, "exe"),
    name = audit_take(log, "comm"),
  })
  local outcome = audit_outcome(log.res) or audit_outcome(log.result)

  -- EXECVE: the arguments, redacted, replace the line in `message` (the raw line holds them whole).
  if rtype == "EXECVE" then
    local args = execve_args(log)
    local command_line = ""
    if args then
      args = redact_args(args)
      command_line = table.concat(args, " ")
      process = process or {}
      process.args = args
      process.command_line = command_line
      process.args_count = tonumber(log.argc)
    end
    record.message = command_line
  end

  record.auditd = { log = log }
  record.user = user
  record.process = process
  if outcome then
    record.event = { outcome = outcome }
  end
  return 1, tonumber(epoch) or timestamp, record
end

-- host.boot.id for records that aren't from the journal (log files: audit.log, unattended-upgrades,
-- the images' own tails), so the docs of a VM's old and new boots can be told apart after a roll,
-- like the journal's (_BOOT_ID, journald_ecs). The kernel's boot_id, read once when fluent-bit
-- loads the script: it's fluent-bit's boot, not the line's, so lines written before a reboot and
-- shipped after it get the new boot's ID. Same form as _BOOT_ID: 32 lower-case hex digits, no
-- dashes (boot_id is a dashed UUID). Unreadable or unexpected: no field.
local BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"

local function read_boot_id()
  local f = io.open(BOOT_ID_PATH, "r")
  if f == nil then
    return nil
  end
  local line = f:read("*l")
  f:close()
  if line == nil then
    return nil
  end
  local id = line:gsub("-", ""):lower()
  if #id ~= 32 or id:find("[^0-9a-f]") then
    return nil
  end
  return id
end

local BOOT_ID = read_boot_id()

-- Needs the `host` table (00_hostname.conf); a host.boot.id already set is kept.
function file_boot_id(tag, timestamp, record)
  if BOOT_ID == nil or type(record.host) ~= "table" then
    return 0, timestamp, record
  end
  local boot = record.host.boot
  if boot == nil then
    record.host.boot = { id = BOOT_ID }
  elseif type(boot) == "table" and boot.id == nil then
    boot.id = BOOT_ID
  else
    return 0, timestamp, record
  end
  return 2, timestamp, record
end
