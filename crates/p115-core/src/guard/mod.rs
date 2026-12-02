//! Anti-risk-control transport primitives: Singleflight coalescing, 24h circuit
//! breaker, read/write adaptive rate limiter, and multi-endpoint health rotation.

pub mod circuit_breaker;
pub mod clock;
pub mod endpoint_pool;
pub mod policy;
pub mod rate_limiter;
pub mod singleflight;

pub use circuit_breaker::{CircuitBreaker, ProbePermit};
pub use clock::{Clock, ManualClock, SystemClock};
pub use endpoint_pool::{EndpointClass, EndpointPool};
pub use policy::{
    GuardEvent, GuardObserver, GuardPolicy, GuardState, NoopGuardObserver, OperationKind,
};
pub use rate_limiter::AdaptiveRateLimiter;
pub use singleflight::Singleflight;
