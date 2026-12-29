//! A wrapper around a SECCOMP context.

#[cfg(feature = "notify")]
use crate::notify::Notifier;

use super::{action::Action, attribute::Attribute, compare::ArgCmp, raw, syscall::Syscall};
use nix::errno::Errno;
use smallvec::SmallVec;
use std::{
    ffi::c_uint,
    fs::OpenOptions,
    io::{self, Seek, SeekFrom},
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
};
use thiserror::Error;

#[cfg(feature = "notify")]
use std::os::fd::FromRawFd;

/// Errors related to filter generation.
#[derive(Debug, Error)]
pub enum Error {
    /// Failure to initialize the context
    #[error("Failed to initialization the Filter context")]
    Initialization,

    /// Failed to set attribute.
    #[error("Failed to set attribute {0}: {1}")]
    SetAttribute(Attribute, Errno),

    /// Failed to add rule.
    #[error("Failed to add rule {0} for {1}: {2}")]
    AddRule(Action, Syscall, Errno),

    /// Failed to write out as BPF
    #[error("Failed to write BPF: {0}")]
    Io(#[from] io::Error),

    /// Failed to export the SECCOMP to BPF.
    #[error("Failed to export to BPF: {0}")]
    Export(Errno),

    /// Failed to load the policy into the process.
    #[error("Failed to load policy: {0}")]
    Load(Errno),

    /// Failed to send the SECCOMP FD to the monitor.
    #[cfg(feature = "notify")]
    #[error("Failed to send FD to notifier")]
    Send,

    /// Failed to prepare notifier
    #[cfg(feature = "notify")]
    #[error("Failed to prepare notifier: {0}")]
    Prepare(String),
}

/// The Filter is a wrapper around a SECCOMP Context.
///
/// This implementation has first-class support for the SECCOMP Notify
/// API, but a lot of the logic needs to be implemented in the
/// application. Firstly, implement the `Notifier` trait for
/// the calling process (The one that loads the filter). Then,
/// use a `notify::Pair` on the monitoring process. A working
/// implementation of both exist in Antimony.
///
/// ## Examples
///
/// Load a basic rule that logs everything but `read`.
/// ```rust,no_run
/// use seccomp::{filter::Filter, action::Action, attribute::Attribute, syscall::Syscall};
/// let mut filter = Filter::new(Action::Log).unwrap();
/// filter.set_attribute(Attribute::NoNewPrivileges(true)).unwrap();
/// filter.add_rule(Action::Allow, Syscall::from_name("read").unwrap()).unwrap();
/// filter.load().expect("Failed to load filter");
/// ```
///
pub struct Filter {
    /// The raw context from libseccomp.
    ctx: raw::scmp_filter_ctx,

    /// The default action
    default: Action,

    #[cfg(feature = "notify")]
    /// The notifier to call when loading the filter
    notifier: Option<Box<dyn Notifier>>,
}
impl Filter {
    /// Construct a new filter with a default action.
    ///
    /// ## Errors
    /// `Error::Initialization`: If the underlying `seccomp_init()` does.
    pub fn new(default: Action) -> Result<Self, Error> {
        let ctx = unsafe { raw::seccomp_init(default.into()) };
        if ctx.is_null() {
            Err(Error::Initialization)
        } else {
            #[cfg(feature = "notify")]
            return Ok(Self {
                ctx,
                default,
                notifier: None,
            });

            #[cfg(not(feature = "notify"))]
            return Ok(Self { ctx, default });
        }
    }

    /// Get the default action
    #[must_use]
    pub const fn default_action(&self) -> Action {
        self.default
    }

    #[cfg(feature = "notify")]
    /// Set a notifier monitor process. See the Notifier trait for more information.
    pub fn set_notifier(&mut self, f: impl Notifier) {
        self.notifier = Some(Box::new(f));
    }

    /// Set an attribute.
    ///
    /// ## Errors
    /// `Error::SetAttribute`: If the underlying `seccomp_attr_set` does.
    pub fn set_attribute(&mut self, attr: Attribute) -> Result<(), Error> {
        match unsafe { raw::seccomp_attr_set(self.ctx, attr.name(), attr.value()) } {
            0 => Ok(()),
            e => Err(Error::SetAttribute(attr, Errno::from_raw(e.wrapping_neg()))),
        }
    }

    /// Add a rule that applies to every invocation of a syscall.
    ///
    /// ## Errors
    /// `Error::AddRule`: If the underlying `seccomp_rule_add` does.
    pub fn add_rule(&mut self, action: Action, syscall: Syscall) -> Result<(), Error> {
        match unsafe { raw::seccomp_rule_add(self.ctx, action.into(), syscall.into(), 0) } {
            0 => Ok(()),
            e => Err(Error::AddRule(
                action,
                syscall,
                Errno::from_raw(e.wrapping_neg()),
            )),
        }
    }

    /// Add a rule with argument comparisons.
    ///
    /// ## Examples
    ///
    /// Allow `read` only when the file descriptor is stdin (0).
    /// ```rust
    /// use seccomp::{filter::Filter, action::Action, syscall::Syscall, compare::{ArgCmp, Compare}};
    /// let mut filter = Filter::new(Action::KillProcess).unwrap();
    /// filter.add_rule_rich(Action::Allow, Syscall::from_name("read").unwrap(), &[ArgCmp::new(0, Compare::Equal, 0)]).unwrap();
    /// ```
    ///
    /// ## Errors
    /// `Error::AddRule`: If the underlying `seccomp_rule_add_array` does.
    pub fn add_rule_rich(
        &mut self,
        action: Action,
        syscall: Syscall,
        args: &[ArgCmp],
    ) -> Result<(), Error> {
        let raw_args: SmallVec<raw::scmp_arg_cmp, 6> =
            args.iter().copied().map(raw::scmp_arg_cmp::from).collect();
        #[allow(clippy::cast_possible_truncation)]
        let arg_cnt = raw_args.len() as c_uint;
        match unsafe {
            raw::seccomp_rule_add_array(
                self.ctx,
                action.into(),
                syscall.into(),
                arg_cnt,
                raw_args.as_ptr(),
            )
        } {
            0 => Ok(()),
            e => Err(Error::AddRule(
                action,
                syscall,
                Errno::from_raw(e.wrapping_neg()),
            )),
        }
    }

    /// Write the filter to a new file with the BPF format of the filter.
    ///
    /// ## Errors
    /// `Error::Export`: If the underlying `seccomp_export_bpf` does.
    pub fn write(&self, path: &Path) -> Result<OwnedFd, Error> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        match unsafe { raw::seccomp_export_bpf(self.ctx, file.as_raw_fd()) } {
            0 => {
                let _ = file.seek(SeekFrom::Start(0))?;
                Ok(file.into())
            }
            e => Err(Error::Export(Errno::from_raw(e.wrapping_neg()))),
        }
    }

    /// Execute the notifier's setup functions. This is necessary
    /// to call before calling `load()`.
    ///
    /// ## Errors
    /// `Error::AddRule` if the underlying `seccomp_rule_add` does.
    #[cfg(feature = "notify")]
    pub fn setup(&mut self) -> Result<(), Error> {
        if let Some(notifier) = &mut self.notifier {
            for (action, call) in notifier.exempt() {
                self.add_rule(action, call)?;
            }
        }

        if let Some(notifier) = &mut self.notifier {
            notifier.prepare().map_err(Error::Prepare)?;
        }
        Ok(())
    }

    #[cfg(feature = "notify")]
    /// Loads the policy, optionally executing a Notifier function.
    ///
    /// ## Errors
    /// `Error::Load`: If the underlying `seccomp_load` does.
    pub fn load(mut self) -> Result<(), Error> {
        match unsafe { raw::seccomp_load(self.ctx) } {
            0 => {
                // The notifier is only present when the filter uses Notify actions.
                // The filter must still be loaded even without one (e.g. Errno/Allow
                // defaults with deny rules), so `seccomp_load` runs unconditionally.
                if let Some(mut notifier) = self.notifier.take() {
                    let fd = unsafe { OwnedFd::from_raw_fd(raw::seccomp_notify_fd(self.ctx)) };
                    notifier.handle(fd);
                }
                Ok(())
            }
            e => Err(Error::Load(Errno::from_raw(e.wrapping_neg()))),
        }
    }

    #[cfg(not(feature = "notify"))]
    /// Loads the policy.
    ///
    /// ## Errors
    /// `Error::Load`: If the underlying `seccomp_load` does.
    pub fn load(self) -> Result<(), Error> {
        match unsafe { raw::seccomp_load(self.ctx) } {
            0 => Ok(()),
            e => Err(Error::Load(Errno::from_raw(e.wrapping_neg()))),
        }
    }
}
impl Drop for Filter {
    fn drop(&mut self) {
        unsafe { raw::seccomp_release(self.ctx) }
    }
}
unsafe impl Send for Filter {}
