/// The machine did not complete the AEAD of a record.
///
/// On a seal nothing about the record is wrong. On an open RFC 8446 §5.2
/// applies: tear down with `bad_record_mac`. A machine reports its own
/// fault during an open the way it reports a forgery, so the two are not
/// told apart.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct AeadError;
