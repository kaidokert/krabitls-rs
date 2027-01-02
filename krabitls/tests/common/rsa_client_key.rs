//! Throwaway RSA-2048 client keypair shared by the RSA mTLS capture
//! harness and its replay test — a test vector, not a real credential.
//! The public half is certified by
//! `testdata/packets_mtls_rsa/client_leaf.der`.

/// Big-endian RSA-2048 modulus.
pub const CLIENT_N_HEX: &str = "a2906830b167480a497efc6bbbe503a038fe4778e6e04f09f2e2e3667140beb6\
     397a86523c0e9129820665dd7d69e60ceac0d9988addfcb9a3316de6f4084af8\
     4f70250a833f057bfa960ec8ede6889c4ca3b79c0decfc394b02e8581ba46dfe\
     132e734223e34900368d9bb2a5087a2c595a444c4b232fc95cc2a766a9e10f7b\
     c4842c28275a0f131ea0ea3d5ffefa208f52a723be2e85beed036195bf96ea5a\
     fa5e28716d708ef59b281d1b80c782e1b18b4992602085f478d550588520d994\
     37ebd17189824cf61f5c0389051167a0679c17e87c61bb1f9a8765bb3a4d0251\
     f1cf04f81ed426c1bd3c9618ac5f8574fe89ce6b89b4945dd58c1a39ac911ba5";

/// Big-endian private exponent.
pub const CLIENT_D_HEX: &str = "14f43731db941c019372a657beaae8da3cae6e0903fd72c2ae0797d72b0ef4e6\
     2927856bd128f1861fa7f27667c5802d370f2f9d0d7d4aa7a504e88d25f471b1\
     6b0fe1fe666777ae00e159bb858abb1e2674cde474191173d31ae757000d244e\
     652b8e18bee67b90e6f73ed3fa98caa2afcbc654ed347662e6ad828565ad4860\
     ef65d75740448190eb2d75aaec68fde78e20eeca81d98505b084d3859c49fc3b\
     2130beb6b8b2076321d28ba4b35bc3213336a109579990a2eb1fbede6632a5d9\
     1a2ef0459fa077e28691a503f9ca369966de82923328b58a1ea295f47b85cca8\
     f2b36cd39a0a93234d2da7313c9191a307c80bd271f0ff74be8a4665149eb791";

pub const CLIENT_E: u32 = 65537;

/// The same key in CRT form, for the signers that take it.
#[allow(dead_code, reason = "the capture harnesses sign with `d`")]
pub mod crt {
    /// Big-endian first prime, the larger.
    pub const CLIENT_P_HEX: &str = "dfad14f9fd983b099a9b16213708963e8a95b6d77344025e16ca9d270863b5a8\
         84931317e4764098570bde49de8de49ff9fb7fcc0ae0c863c853c4b7ee20284c\
         74d1cc2a58656e68051b12893d068aa717f0fad5498b7114df1d73947975deae\
         2118a994f996207ced2161f80e1dbf81df180b5500a6d288081384515ba964fd";

    /// Big-endian second prime.
    pub const CLIENT_Q_HEX: &str = "ba0e7b044b30d3215bb4b50d14bc8f1c7d9bf44cd197031b54d99801ed52502a\
         3a283e4ae68d2d0a0ecc7befae4d7bbd9ba034b0e742ac42fae25e9ae7dac3be\
         580c72066b19281ae6714287d73fee273956202121bf76b3865046658f8a8208\
         2c864ecf5a54bb869477be4a5aecedbca702bcb96a72959cf36d5ff0606d65c9";

    /// Big-endian `d mod (p - 1)`.
    pub const CLIENT_DP_HEX: &str = "77797e20e2223436b70c6bcfa613c21cf9ed6a52bed0eeeacf05bed7a09591ec\
         c793bfb91d6144b39a9b4e4aeac3a40107881d0522325b176163cd49e9b9e78c\
         9f4188ea7d7900763373f87cb1ca12b99a0230194945604ba3b999890f2fb498\
         1239982b68fd95b0e500d5d1a7c8a00880dfd8fdb871633722093abe3255d309";

    /// Big-endian `d mod (q - 1)`.
    pub const CLIENT_DQ_HEX: &str = "3ba6f0e20b8977e7b6135608ffa104f149847aeb3637889376bcdcf3a13746e4\
         8308ec0fefa34bd171b535f73e973119359043d48410e85201461ab6e7a74822\
         faefe28f143f58906759e0ced4c07686b4e75c1dc34833b29359a17866712e07\
         98dee6ddac44866b3ba6b8a7f6470861f7d9f4d02dc4d71b1f20ee258f8503a1";

    /// Big-endian `q⁻¹ mod p`.
    pub const CLIENT_QINV_HEX: &str = "afe2786d26867acd407c975ef2015f80a9a7156107043288e4fd3b1efe50200e\
         f78ef7693a329359a9cfea5833cdc72d63e15f7d87ced5600fa2e40e61479ab6\
         8fd9680498a117a5e407fc996fbefa97916ac6ed5829eaa675f90365a04227f0\
         3c8a94a23cae575df5400a048eb692a31be93f534ba2e425ee4c51efeac717d8";
}
