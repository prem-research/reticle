use sev::firmware::guest::Firmware;
use tokio::sync::Mutex;

pub type SharedFirmware = Mutex<Firmware>;
