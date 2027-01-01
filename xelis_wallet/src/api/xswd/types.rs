use indexmap::{IndexMap, IndexSet};
use serde::{Serialize, Deserialize};
use std::{
    collections::HashMap,
    fmt,
    hash::{Hash, Hasher},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc
    }
};
use xelis_common::{
    api::daemon::NotifyEvent as DaemonNotifyEvent,
    rpc::{RpcRequest, tid},
    serializer::{Error as SerializationError, *},
    tokio::{
        sync::Mutex,
        task::JoinHandle
    }
};

use super::trim_wallet_prefix;

// Used for context only
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct XSWDAppId(pub Arc<String>);

tid!(XSWDAppId);

// Application state shared between all threads
// Built from the application data
pub struct AppState {
    // Application ID in hexadecimal format
    id: XSWDAppId,
    // Name of the app
    name: String,
    // Small description of the app
    description: String,
    // URL of the app if exists
    url: Option<String>,
    // All permissions for each method based on user config
    permissions: Mutex<IndexMap<String, Permission>>,
    // Do we have a pending request?
    is_requesting: AtomicBool,
    // Daemon events subscribed by the application
    // with the task forwarding them to the application
    node_events: Mutex<HashMap<DaemonNotifyEvent, JoinHandle<()>>>,
}

tid!(AppState);

impl Hash for AppState {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.0.hash(state);
    }
}

impl PartialEq for AppState {
    fn eq(&self, other: &Self) -> bool {
        self.id.0.eq(&other.id.0)
    }
}

impl Eq for AppState {}

pub type AppStateShared = Arc<AppState>;

impl AppState {
    pub fn new(data: ApplicationData) -> Self {
        Self {
            id: XSWDAppId(Arc::new(data.id)),
            name: data.name,
            description: data.description,
            url: data.url,
            permissions: Mutex::new(data.permissions.into_iter().map(|k| (trim_wallet_prefix(&k).to_owned(), Permission::Ask)).collect()),
            is_requesting: AtomicBool::new(false),
            node_events: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_permissions(data: ApplicationData, permissions: IndexMap<String, Permission>) -> Self {
        Self {
            id: XSWDAppId(Arc::new(data.id)),
            name: data.name,
            description: data.description,
            url: data.url,
            permissions: Mutex::new(permissions),
            is_requesting: AtomicBool::new(false),
            node_events: Mutex::new(HashMap::new()),
        }
    }

    #[inline(always)]
    pub fn id(&self) -> &XSWDAppId {
        &self.id
    }

    #[inline(always)]
    pub fn get_id(&self) -> &str {
        &self.id.0
    }

    #[inline(always)]
    pub fn get_name(&self) -> &String {
        &self.name
    }

    #[inline(always)]
    pub fn get_description(&self) -> &String {
        &self.description
    }

    #[inline(always)]
    pub fn get_url(&self) -> &Option<String> {
        &self.url
    }

    #[inline(always)]
    pub fn get_permissions(&self) -> &Mutex<IndexMap<String, Permission>> {
        &self.permissions
    }

    #[inline(always)]
    pub fn is_requesting(&self) -> bool {
        self.is_requesting.load(Ordering::SeqCst)
    }

    #[inline(always)]
    pub fn set_requesting(&self, value: bool) {
        self.is_requesting.store(value, Ordering::SeqCst);
    }

    // Daemon events subscribed by the application
    #[inline(always)]
    pub(super) fn node_events(&self) -> &Mutex<HashMap<DaemonNotifyEvent, JoinHandle<()>>> {
        &self.node_events
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ApplicationData {
    // Application ID in hexadecimal format
    id: String,
    // Name of the app
    name: String,
    // Small description of the app
    description: String,
    // URL of the app if exists
    url: Option<String>,
    // Permissions per RPC method
    // This is useful to request in one time all permissions
    #[serde(default)]
    permissions: IndexSet<String>
}

impl ApplicationData {
    pub fn get_id(&self) -> &String {
        &self.id
    }

    pub fn get_name(&self) -> &String {
        &self.name
    }

    pub fn get_description(&self) -> &String {
        &self.description
    }

    pub fn get_url(&self) -> &Option<String> {
        &self.url
    }

    pub fn get_permissions(&self) -> &IndexSet<String> {
        &self.permissions
    }
}

impl Serializer for ApplicationData {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let id = String::read(reader)?;
            let name = String::read(reader)?;
            let description = String::read(reader)?;
            let url = Option::read(reader)?;
            let permissions = IndexSet::read(reader)?;

            Ok(Self {
                id,
                name,
                description,
                url,
                permissions
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.id.write(writer)?;
            self.name.write(writer)?;
            self.description.write(writer)?;
            self.url.write(writer)?;
            self.permissions.write(writer)
        })
    }
}

pub type EncryptionKey = [u8; 32];

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
#[serde(tag = "mode")]
pub enum EncryptionMode {
    // Encrypt the data using AES-GCM
    #[serde(rename = "aes")]
    AES {
        #[serde(with = "hex")]
        key: EncryptionKey
    },
    // Encrypt the data using ChaCha20Poly1305 AEAD cipher
    #[serde(rename = "chacha20poly1305")]
    Chacha20Poly1305 {
        #[serde(with = "hex")]
        key: EncryptionKey
    }
}

impl Serializer for EncryptionMode {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let mode = u8::read(reader)?;
            match mode {
                0 => Ok(Self::AES { key: <[u8; 32]>::read(reader)? }),
                1 => Ok(Self::Chacha20Poly1305 { key: <[u8; 32]>::read(reader)? }),
                tag => Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown XSWD encryption mode tag {tag}")))
            }
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            match self {
                Self::AES { key } => {
                    0u8.write(writer)?;
                    key.write(writer)
                }
                Self::Chacha20Poly1305 { key } => {
                    1u8.write(writer)?;
                    key.write(writer)
                }
            }
        })
    }

    fn size(&self) -> usize {
        1 + 32 // 1 byte for mode + 32 bytes for key
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ApplicationDataRelayer {
    // Actual application data
    pub app_data: ApplicationData,
    // Relayer URL where we should connect
    // to communicate with the application
    pub relayer: String,
    // Encryption mode to use for the relayer
    pub encryption_mode: Option<EncryptionMode>,
}

impl Serializer for ApplicationDataRelayer {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let app_data = ApplicationData::read(reader)?;
            let n = u16::read(reader)?;
            let relayer = String::from_utf8(reader.read_vec(n as usize)?)
                .map_err(|error| SerializationError::new(error)
                    .context("decoding UTF-8 string")
                )?;
            let encryption_mode = Option::read(reader)?;
            Ok(Self {
                app_data,
                relayer,
                encryption_mode
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.app_data.write(writer)?;

            let bytes = self.relayer.as_bytes();
            (bytes.len() as u16).write(writer)?;
            bytes.write(writer)?;

            self.encryption_mode.write(writer)
        })
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Allow,
    Reject,
    Ask
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => write!(f, "allow"),
            Self::Reject => write!(f, "reject"),
            Self::Ask => write!(f, "ask"),
        }
    }
}

pub enum PermissionRequest<'a> {
    Application,
    Request(&'a RpcRequest)
}

#[derive(Debug, Clone, Copy)]
pub enum PermissionResult {
    Accept,
    Reject,
    AlwaysAccept,
    AlwaysReject
}

impl PermissionResult {
    pub fn is_positive(&self) -> bool {
        match self {
            Self::Accept | Self::AlwaysAccept => true,
            _ => false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_mode_serialization() {
        let aes_mode = EncryptionMode::AES {
            key: [0; 32]
        };
        let serialized = serde_json::to_string(&aes_mode).unwrap();
        let deserialized: EncryptionMode = serde_json::from_str(&serialized).unwrap();
        assert_eq!(aes_mode, deserialized);
    }
}