// use elevated_command::Command;
// use std::process::Command as StdCommand;

use runas::Command;

pub fn run_command(cmd_str: &str) -> std::io::Result<()> {
    let mut cmd = Command::new("cmd.exe");
    let s = cmd.args(&["/C", cmd_str]).status()?;
    if s.success() {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "run command failed: {cmd_str} ({s})"
    )))
}

use winreg::RegKey;
use winreg::enums::*;
pub fn configure_webdav_auth(allow_http: bool) -> std::io::Result<()> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let path = r"SYSTEM\CurrentControlSet\Services\WebClient\Parameters";
    let (my_app_key, disposition) = hklm.create_subkey_with_flags(path, KEY_WRITE | KEY_READ)?;
    match disposition {
        REG_CREATED_NEW_KEY => println!("成功创建新键: HKLM\\{}", path),
        REG_OPENED_EXISTING_KEY => println!("成功打开已存在的键: HKLM\\{}", path),
    }
    let value: u32 = if allow_http { 2 } else { 1 };
    my_app_key.set_value("BasicAuthLevel", &value)?;
    Ok(())
}
