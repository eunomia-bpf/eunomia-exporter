//! The eBPF program interface the exporter uses, implemented on eunomia-bpf's
//! loader library (`bpf-loader-lib`).

use std::{
    any::Any,
    sync::{mpsc, Arc, Mutex, Weak},
    thread::JoinHandle,
};

use anyhow::{anyhow, Context, Result};
use bpf_loader_lib::{
    export_event::{EventHandler, ExportFormatType, ReceivedEventData},
    meta::ComposedObject,
    skeleton::{builder::BpfSkeletonBuilder, handle::PollingHandle},
};

/// One event exported by the eBPF program, as a JSON string
pub struct BPFEvent<'a> {
    pub message: &'a str,
}

/// Receives the events exported by a running eBPF program
pub trait HandleBPFEvent {
    fn on_event(&self, event: &BPFEvent);
}

type Handler = Weak<dyn HandleBPFEvent + Send + Sync>;

/// Forwards the loader's JSON events to the registered handler
struct ForwardEvents(Option<Handler>);

impl EventHandler for ForwardEvents {
    fn handle_event(&self, _context: Option<Arc<dyn Any>>, data: ReceivedEventData) {
        let (Some(handler), ReceivedEventData::JsonText(message)) = (&self.0, data) else {
            return;
        };
        if let Some(handler) = handler.upgrade() {
            handler.on_event(&BPFEvent { message });
        }
    }
}

/// An eBPF program from a `package.json`, loaded and polled on its own thread
pub struct BPFProgram {
    package: ComposedObject,
    handler: Option<Handler>,
    poll_handle: Mutex<Option<PollingHandle>>,
    worker: Mutex<Option<JoinHandle<Result<()>>>>,
}

impl BPFProgram {
    /// Parse a `package.json` produced by `ecc`
    pub fn create_ebpf_program(package_json: String) -> Result<BPFProgram> {
        let package = serde_json::from_str::<ComposedObject>(&package_json)
            .context("Failed to parse the eBPF package")?;
        Ok(BPFProgram {
            package,
            handler: None,
            poll_handle: Mutex::new(None),
            worker: Mutex::new(None),
        })
    }

    /// Set the handler that receives the program's events
    pub fn register_handler<H: HandleBPFEvent + Send + Sync + 'static>(
        &mut self,
        handler: Weak<H>,
    ) {
        self.handler = Some(handler as Handler);
    }

    /// Load and attach the program, then start polling its events on a new
    /// thread. Returns once the program is attached, or with the load error.
    pub fn run(&self) -> Result<()> {
        let package = self.package.clone();
        let handler = self.handler.clone();
        let (attached, attach_result) =
            mpsc::channel::<std::result::Result<PollingHandle, String>>();
        let worker = std::thread::spawn(move || -> Result<()> {
            let skeleton = match BpfSkeletonBuilder::from_json_package(&package, None)
                .build()
                .and_then(|skeleton| skeleton.load_and_attach())
            {
                Ok(skeleton) => skeleton,
                Err(err) => {
                    let message = format!("{err:#}");
                    let _ = attached.send(Err(message.clone()));
                    return Err(anyhow!(message));
                }
            };
            let _ = attached.send(Ok(skeleton.create_poll_handle()));
            skeleton.wait_and_poll_to_handler(
                ExportFormatType::Json,
                Some(Arc::new(ForwardEvents(handler))),
                None,
            )
        });
        let poll_handle = attach_result
            .recv()
            .map_err(|_| anyhow!("The eBPF loader thread exited before attaching"))?
            .map_err(|err| anyhow!("Failed to load and attach the eBPF program: {err}"))?;
        *self.poll_handle.lock().unwrap() = Some(poll_handle);
        *self.worker.lock().unwrap() = Some(worker);
        Ok(())
    }

    /// Block until the polling thread started by `run` exits
    pub fn wait_and_poll(&self) -> Result<()> {
        let worker = self
            .worker
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow!("The eBPF program is not running"))?;
        worker
            .join()
            .map_err(|_| anyhow!("The eBPF polling thread panicked"))?
    }

    /// Ask the polling thread to stop; the program is detached when it exits
    pub fn stop(&self) {
        if let Some(handle) = self.poll_handle.lock().unwrap().as_ref() {
            handle.terminate();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BPFProgram;

    #[test]
    fn test_create_ebpf_program_from_package() {
        let package = std::fs::read_to_string("tests/package.json").unwrap();
        let program = BPFProgram::create_ebpf_program(package).unwrap();
        assert_eq!(program.package.meta.bpf_skel.progs.len(), 4);
        assert!(BPFProgram::create_ebpf_program("{}".into()).is_err());
    }

    #[test]
    fn test_wait_before_run_is_an_error() {
        let package = std::fs::read_to_string("tests/package.json").unwrap();
        let program = BPFProgram::create_ebpf_program(package).unwrap();
        assert!(program.wait_and_poll().is_err());
        program.stop();
    }
}
