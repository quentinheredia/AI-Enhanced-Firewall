//! Feature vector schema 1. Same layout as `harness/include/fw_model_abi.h`.

pub const FEATURE_SCHEMA: u16 = 1;
pub const N_FEATURES: usize = 32;
pub const MISSING: i32 = i32::MIN;
pub const SCORE_ONE: u32 = 65_536;

macro_rules! features {
    ($($name:ident = $text:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Feature { $($name),+ }

        impl Feature {
            pub const ALL: [Feature; N_FEATURES] = [$(Feature::$name),+];
            /// Name used in manifests.
            pub fn name(self) -> &'static str {
                match self { $(Feature::$name => $text),+ }
            }
            pub const fn bit(self) -> u64 { 1 << self as u8 }
        }
    };
}

features! {
    Proto = "PROTO", DstPort = "DST_PORT", SrcPortClass = "SRC_PORT_CLASS",
    Direction = "DIRECTION", DstNetBucket = "DST_NET_BUCKET", DstReputation = "DST_REPUTATION",
    DurationMs = "DURATION_MS", PktsOut = "PKTS_OUT", PktsIn = "PKTS_IN",
    BytesOut = "BYTES_OUT", BytesIn = "BYTES_IN", LenMeanOut = "LEN_MEAN_OUT",
    LenMeanIn = "LEN_MEAN_IN", LenStdOut = "LEN_STD_OUT", LenStdIn = "LEN_STD_IN",
    IatMeanUs = "IAT_MEAN_US", IatStdUs = "IAT_STD_US", IatMinUs = "IAT_MIN_US",
    IatMaxUs = "IAT_MAX_US", TcpSyn = "TCP_SYN", TcpRst = "TCP_RST", TcpFin = "TCP_FIN",
    TcpInitWindow = "TCP_INIT_WINDOW", SynSynackUs = "SYN_SYNACK_US", Ttl = "TTL",
    TlsFlags = "TLS_FLAGS", Ja4Bucket = "JA4_BUCKET", SniLen = "SNI_LEN",
    SniEntropyQ8 = "SNI_ENTROPY_Q8", DnsAgeMs = "DNS_AGE_MS",
    PayloadEntropyQ8 = "PAYLOAD_ENTROPY_Q8", Checkpoint = "CHECKPOINT",
}

impl Feature {
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FeatureVector {
    schema: u16,
    count: u16,
    reserved0: u32,
    valid: u64,
    pub flow_hash: u64,
    pub trigger_ns: u64,
    q: [i32; N_FEATURES],
    f: [f32; N_FEATURES],
    reserved1: [u8; 32],
}

const _: () = {
    assert!(std::mem::size_of::<FeatureVector>() == 320);
    assert!(std::mem::offset_of!(FeatureVector, valid) == 8);
    assert!(std::mem::offset_of!(FeatureVector, q) == 32);
    assert!(std::mem::offset_of!(FeatureVector, f) == 160);
};

impl Default for FeatureVector {
    fn default() -> Self {
        Self {
            schema: FEATURE_SCHEMA,
            count: N_FEATURES as u16,
            reserved0: 0,
            valid: 0,
            flow_hash: 0,
            trigger_ns: 0,
            q: [MISSING; N_FEATURES],
            f: [f32::from_bits(0x7FC0_0000); N_FEATURES],
            reserved1: [0; 32],
        }
    }
}

impl FeatureVector {
    /// Values saturate, and can never collide with the "missing" sentinel.
    pub fn set(&mut self, feature: Feature, value: i64) {
        let v = value.clamp(i64::from(i32::MIN) + 1, i64::from(i32::MAX)) as i32;
        let i = feature as usize;
        self.q[i] = v;
        self.f[i] = v as f32;
        self.valid |= feature.bit();
    }
    pub fn set_opt(&mut self, feature: Feature, value: Option<i64>) {
        if let Some(v) = value {
            self.set(feature, v);
        }
    }
    /// Rebuilds a vector from stored values (self-test cases).
    pub fn from_raw(valid: u64, q: &[i32; N_FEATURES]) -> Self {
        let mut x = Self::default();
        for f in Feature::ALL {
            if valid & f.bit() != 0 {
                x.set(f, i64::from(q[f as usize]));
            }
        }
        x
    }
    pub fn valid(&self) -> u64 {
        self.valid
    }
    pub fn ints(&self) -> &[i32; N_FEATURES] {
        &self.q
    }
    pub fn floats(&self) -> &[f32; N_FEATURES] {
        &self.f
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawScore {
    /// 0..=65536 for 0.0..=1.0; higher is more malicious.
    pub score_q16: u32,
    /// 0 = none; otherwise listed in the manifest.
    pub reason_code: u16,
    pub reserved: u16,
}
