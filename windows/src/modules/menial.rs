use crate::{
    ctx::Ctx,
    sys::{self, Data, Hive},
};
use anyhow::Context;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Conf {
    reg: Vec<Reg>,
    #[serde(default)]
    cmd: Vec<Cmd>,
    #[serde(default)]
    sids: HashMap<String, String>,
    #[serde(default)]
    right: Vec<Right>,
    #[serde(default)]
    ask: Vec<Ask>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Right {
    name: String,
    desc: String,
    need: Vec<String>,
    #[serde(default)]
    may: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ask {
    question: String,
    // true = don't ask
    check: Option<String>,
    yes: Option<String>,
    no: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reg {
    desc: String,
    hive: Hive,
    key: String,
    name: String,
    data: Data,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cmd {
    desc: String,
    run: String,
    // true = already done
    check: Option<String>,
}

#[derive(Default)]
struct Tally {
    fixed: u32,
    ok: u32,
    failed: u32,
}

impl Tally {
    fn add(&mut self, ctx: &Ctx, desc: &str, res: anyhow::Result<bool>) {
        match res {
            Ok(true) => self.fixed += 1,
            Ok(false) => {
                self.ok += 1;
                ctx.debug(format!("ok: {desc}"));
            }
            Err(e) => {
                self.failed += 1;
                ctx.info(format!("FAILED {desc}: {e}"));
            }
        }
    }
}

// tab-separated: right, sid, name
const RIGHTS: &str = r#"
$inf = "$env:TEMP\wyn-rights-cur.inf"
secedit /export /cfg $inf /areas USER_RIGHTS /quiet | Out-Null
if ($LASTEXITCODE) { throw "secedit export failed: $LASTEXITCODE" }
$lines = Get-Content $inf
Remove-Item $inf
function Sid($n) { try { ([Security.Principal.NTAccount]$n).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $n } }
function Name($s) { try { ([Security.Principal.SecurityIdentifier]$s).Translate([Security.Principal.NTAccount]).Value } catch { "unknown account $s" } }
foreach ($l in $lines) {
    if ($l -notmatch '^(Se\w+)\s*=\s*(.*)$') { continue }
    $r = $Matches[1]
    foreach ($m in $Matches[2].Split(',').Trim()) {
        if (-not $m) { continue }
        if ($m[0] -eq '*') { $s = $m.Substring(1); $n = Name $s } else { $s = Sid $m; $n = $m }
        "$r`t$s`t$n"
    }
}
Get-CimInstance Win32_Service | Where-Object { $_.StartMode -ne 'Disabled' -and $_.StartName } | ForEach-Object {
    $s = Sid ($_.StartName -replace '^\.\\', "$env:COMPUTERNAME\")
    if ($s -like 'S-1-5-21-*') { "service`t$s`t$($_.Name)" }
}
"#;

// service, apppool, vm, restricted service
const SERVICE_SIDS: [&str; 4] = ["S-1-5-80-", "S-1-5-82-", "S-1-5-83-", "S-1-5-99-"];

type Members = BTreeMap<String, Vec<(String, String)>>;

fn parse_rights(out: &str) -> Members {
    let mut m = Members::new();
    for l in out.lines() {
        if let [right, sid, name] = l.trim_end().splitn(3, '\t').collect::<Vec<_>>()[..] {
            m.entry(right.into()).or_default().push((sid.into(), name.into()));
        }
    }
    m
}

// none = already right
fn fix_right(r: &Right, sids: &HashMap<String, String>, cur: &Members) -> anyhow::Result<Option<(String, String)>> {
    let sid = |n: &String| sids.get(n).with_context(|| format!("{n} is not in [sids]"));
    let need = r.need.iter().map(sid).collect::<anyhow::Result<Vec<_>>>()?;
    let may = r.may.iter().map(sid).collect::<anyhow::Result<Vec<_>>>()?;
    let have = cur.get(&r.name).map_or(&[][..], |v| v);
    let runs_service = |s: &String| r.name == "SeServiceLogonRight" && cur.get("service").is_some_and(|v| v.iter().any(|(x, _)| x == s));
    let (keep, drop): (Vec<_>, Vec<_>) = have.iter().partition(|(s, _)| {
        need.contains(&s) || may.contains(&s) || SERVICE_SIDS.iter().any(|p| s.starts_with(p)) || runs_service(s)
    });
    let add: Vec<_> = r.need.iter().zip(&need).filter(|(_, s)| !have.iter().any(|(h, _)| h == **s)).collect();
    if drop.is_empty() && add.is_empty() {
        return Ok(None);
    }
    let diff: Vec<_> = drop.iter().map(|(_, n)| format!("remove {n}")).chain(add.iter().map(|(n, _)| format!("add {n}"))).collect();
    let want: Vec<_> = keep.iter().map(|(s, _)| s).chain(add.iter().map(|(_, s)| **s)).map(|s| format!("*{s}")).collect();
    Ok(Some((diff.join(", "), format!("{} = {}", r.name, want.join(",")))))
}

fn rights(ctx: &Ctx, conf: &Conf, t: &mut Tally) {
    let cur = sys::query(RIGHTS).map(|o| parse_rights(&o)).and_then(|m| {
        anyhow::ensure!(m.keys().any(|k| k.starts_with("Se")), "no user rights exported");
        Ok(m)
    });
    let cur = match cur {
        Ok(m) => m,
        Err(e) => return t.add(ctx, "User rights", Err(e)),
    };
    for (_, n) in cur.get("service").into_iter().flatten() {
        ctx.info(format!("User rights: service {n} runs as a normal account, check it"));
    }
    for r in &conf.right {
        let desc = format!("User rights: {}", r.desc);
        let res = fix_right(r, &conf.sids, &cur).and_then(|fix| {
            let Some((diff, line)) = fix else { return Ok(false) };
            ctx.info(format!("{desc}: {diff}"));
            sys::run(ctx, &format!(
                r#"$inf = "$env:TEMP\wyn-rights.inf"; $db = "$env:TEMP\wyn-rights.sdb"
@'
[Unicode]
Unicode=yes
[Version]
signature="$CHICAGO$"
Revision=1
[Privilege Rights]
{line}
'@ | Set-Content $inf -Encoding Unicode
Remove-Item $db -ErrorAction SilentlyContinue
secedit /configure /db $db /cfg $inf /areas USER_RIGHTS /quiet"#
            ))
            .map(|_| true)
        });
        t.add(ctx, &desc, res);
    }
}

// orphaned sids throw
const RDP_USERS: &str = r#"
$on = (Get-CimInstance Win32_TerminalServiceSetting -Namespace root\cimv2\TerminalServices).AllowTSConnections
"RDP is $(if ($on) { 'on' } else { 'off' }), users allowed to use it:"
foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555') {
    $n = (Get-LocalGroup -SID $sid).Name
    $g = [ADSI]"WinNT://$env:COMPUTERNAME/$n,group"
    $m = @($g.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    "  ${n}: $(if ($m) { $m -join ', ' } else { '(none)' })"
}
"#;

pub fn run(ctx: &Ctx) -> anyhow::Result<()> {
    let conf: Conf = ctx.load("menial.toml")?;
    let mut t = Tally::default();
    for r in &conf.reg {
        let res = sys::reg_get(r.hive, &r.key, &r.name).and_then(|cur| {
            if cur.as_ref() == Some(&r.data) {
                return Ok(false);
            }
            let cur = cur.map_or("(unset)".into(), |c| c.to_string());
            ctx.info(format!("{}: {cur} -> {}", r.desc, r.data));
            sys::reg_set(ctx, r.hive, &r.key, &r.name, &r.data).map(|_| true)
        });
        t.add(ctx, &r.desc, res);
    }
    for c in &conf.cmd {
        let res = c.check.as_deref().map_or(Ok(false), sys::check).and_then(|done| {
            if done {
                return Ok(false);
            }
            ctx.info(&c.desc);
            sys::run(ctx, &c.run).map(|_| true)
        });
        t.add(ctx, &c.desc, res);
    }
    rights(ctx, &conf, &mut t);
    for a in &conf.ask {
        let res = a.check.as_deref().map_or(Ok(false), sys::check).and_then(|skip| {
            let cmd = if skip { None } else { ctx.ask(&a.question).and_then(|y| if y { a.yes.as_ref() } else { a.no.as_ref() }) };
            cmd.map_or(Ok(false), |c| sys::run(ctx, c).map(|_| true))
        });
        t.add(ctx, &a.question, res);
    }
    match sys::query(RDP_USERS) {
        Ok(o) => o.lines().for_each(|l| ctx.info(l)),
        Err(e) => t.add(ctx, "List RDP users", Err(e)),
    }
    ctx.info(format!("menial: {} to fix, {} already ok, {} failed", t.fixed, t.ok, t.failed));
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/menial.rs"]
mod tests;
