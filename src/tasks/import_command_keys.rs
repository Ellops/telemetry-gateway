use loco_rs::prelude::*;

use crate::{data::command_keys::parse_key_file, models::device_command_keys};

/// Imports the command keys a provisioning tool exported, for devices already registered here.
pub struct ImportCommandKeys;

#[async_trait]
impl Task for ImportCommandKeys {
    fn task(&self) -> TaskInfo {
        TaskInfo {
            name: "keys:import".to_string(),
            detail: "Import per-device command keys from a provisioning tool's key file. The \
                     whole file is checked first: one bad entry or unknown device imports \
                     nothing.\nUsage:\ncargo loco task keys:import file:keys.json"
                .to_string(),
        }
    }

    async fn run(&self, ctx: &AppContext, vars: &task::Vars) -> Result<()> {
        let path = vars
            .cli_arg("file")
            .map_err(|_| Error::string("file is mandatory: keys:import file:keys.json"))?;
        let json = std::fs::read_to_string(path)
            .map_err(|err| Error::string(&format!("cannot read {path}: {err}")))?;
        let keys = parse_key_file(&json).map_err(|err| Error::string(&err.to_string()))?;
        let written = device_command_keys::Model::import(&ctx.db, &keys).await?;
        tracing::info!(count = written, "command keys imported");
        println!(
            "Imported {written} command key(s). The file holds secrets: delete it once every \
             gateway that needs it has imported it."
        );
        Ok(())
    }
}
