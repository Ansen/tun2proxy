use crate::error::Result;
use std::os::raw::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

/// # Safety
///
/// set traffic status callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tun2proxy_set_traffic_status_callback(
    send_interval_secs: u32,
    callback: Option<unsafe extern "C" fn(*const TrafficStatus, *mut c_void)>,
    ctx: *mut c_void,
) {
    if let Ok(mut cb) = TRAFFIC_STATUS_CALLBACK.lock() {
        *cb = Some(TrafficStatusCallback(callback, ctx));
        HAS_CALLBACK.store(callback.is_some(), Ordering::Release);
    } else {
        log::error!("set traffic status callback failed");
    }
    if send_interval_secs > 0 {
        SEND_INTERVAL_SECS.store(send_interval_secs as u64, Ordering::Relaxed);
    }
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct TrafficStatus {
    pub tx: u64,
    pub rx: u64,
}

#[derive(Clone)]
struct TrafficStatusCallback(Option<unsafe extern "C" fn(*const TrafficStatus, *mut c_void)>, *mut c_void);

impl TrafficStatusCallback {
    unsafe fn call(self, info: &TrafficStatus) {
        if let Some(cb) = self.0 {
            unsafe { cb(info, self.1) };
        }
    }
}

unsafe impl Send for TrafficStatusCallback {}
unsafe impl Sync for TrafficStatusCallback {}

static TRAFFIC_STATUS_CALLBACK: Mutex<Option<TrafficStatusCallback>> = Mutex::new(None);
static HAS_CALLBACK: AtomicBool = AtomicBool::new(false);
static SEND_INTERVAL_SECS: AtomicU64 = AtomicU64::new(1);
static TX_BYTES: AtomicU64 = AtomicU64::new(0);
static RX_BYTES: AtomicU64 = AtomicU64::new(0);
static START_INSTANT: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
static LAST_REPORT_MS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn traffic_status_update(delta_tx: usize, delta_rx: usize) -> Result<()> {
    if !HAS_CALLBACK.load(Ordering::Relaxed) {
        return Ok(());
    }
    let tx = TX_BYTES.fetch_add(delta_tx as u64, Ordering::Relaxed).wrapping_add(delta_tx as u64);
    let rx = RX_BYTES.fetch_add(delta_rx as u64, Ordering::Relaxed).wrapping_add(delta_rx as u64);
    let now_ms = START_INSTANT.elapsed().as_millis() as u64;
    let interval_ms = SEND_INTERVAL_SECS.load(Ordering::Relaxed).saturating_mul(1000);
    let last_ms = LAST_REPORT_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(last_ms) >= interval_ms
        && LAST_REPORT_MS
            .compare_exchange(last_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        send_traffic_stat(&TrafficStatus { tx, rx })?;
    }
    Ok(())
}

fn send_traffic_stat(traffic_status: &TrafficStatus) -> Result<()> {
    if let Ok(cb) = TRAFFIC_STATUS_CALLBACK.lock()
        && let Some(cb) = cb.clone()
    {
        unsafe { cb.call(traffic_status) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CallbackResetGuard;

    impl Drop for CallbackResetGuard {
        fn drop(&mut self) {
            unsafe {
                tun2proxy_set_traffic_status_callback(1, None, std::ptr::null_mut());
            }
        }
    }

    #[test]
    fn atomic_traffic_status_accumulates_and_rate_limits() {
        #[derive(Default)]
        struct Recorded {
            calls: AtomicU64,
            last_tx: AtomicU64,
            last_rx: AtomicU64,
        }

        unsafe extern "C" fn cb(status: *const TrafficStatus, ctx: *mut c_void) {
            let status = unsafe { &*status };
            let rec = unsafe { &*(ctx as *const Recorded) };
            rec.calls.fetch_add(1, Ordering::Relaxed);
            rec.last_tx.store(status.tx, Ordering::Relaxed);
            rec.last_rx.store(status.rx, Ordering::Relaxed);
        }

        let recorded = Recorded::default();
        let _guard = CallbackResetGuard;
        let base_tx = TX_BYTES.load(Ordering::Relaxed);
        let base_rx = RX_BYTES.load(Ordering::Relaxed);

        // 先确保没有回调时不累加
        unsafe {
            tun2proxy_set_traffic_status_callback(1, None, std::ptr::null_mut());
        }
        traffic_status_update(100, 200).unwrap();
        assert_eq!(TX_BYTES.load(Ordering::Relaxed), base_tx);
        assert_eq!(RX_BYTES.load(Ordering::Relaxed), base_rx);

        // 注册回调并将上次汇报时间回拨到 0，保证立即触发一次回调
        unsafe {
            tun2proxy_set_traffic_status_callback(1, Some(cb), (&recorded as *const Recorded).cast_mut().cast());
        }
        // 确保启动时间超过 1s 或把间隔视为已到期：通过将 LAST_REPORT_MS 设为 0 并在时间不足时等待
        let elapsed_ms = START_INSTANT.elapsed().as_millis() as u64;
        if elapsed_ms < 1000 {
            std::thread::sleep(std::time::Duration::from_millis(1005 - elapsed_ms));
        }
        LAST_REPORT_MS.store(0, Ordering::Relaxed);

        traffic_status_update(10, 20).unwrap();
        traffic_status_update(30, 40).unwrap();

        assert!(TX_BYTES.load(Ordering::Relaxed) >= base_tx + 40);
        assert!(RX_BYTES.load(Ordering::Relaxed) >= base_rx + 60);
        assert!(recorded.calls.load(Ordering::Relaxed) >= 1);
        assert!(recorded.last_tx.load(Ordering::Relaxed) >= base_tx + 10);
        assert!(recorded.last_rx.load(Ordering::Relaxed) >= base_rx + 20);
    }
}
