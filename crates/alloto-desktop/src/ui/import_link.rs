//! Clients that add Alloto from a link instead of a file Alloto writes.
//!
//! The link opens the client's own "add provider" window and the user confirms
//! there. It only ever carries a placeholder where the key goes: a link can end
//! up in logs and in the other app's history, so the real key is copied and
//! pasted by the user.

use super::contract::ClientId;

/// What Cherry Studio shows as the key until the user replaces it.
pub const KEY_PLACEHOLDER: &str = "REPLACE-WITH-YOUR-ALLOTO-KEY";

/// Cherry Studio's provider import: `data` is the Base64 of a JSON object with
/// the provider id, name, type, address and key. The tests decode it.
const CHERRY_STUDIO: &str = concat!(
    "cherrystudio://providers/api-keys?v=1&data=",
    "eyJpZCI6ImFsbG90byIsIm5hbWUiOiJBbGxvdG8iLCJ0eXBlIjoib3BlbmFpIiwiYmFzZVVy",
    "bCI6Imh0dHBzOi8vYXBpLmFsbG90by5haS92MSIsImFwaUtleSI6IlJFUExBQ0UtV0lUSC1Z",
    "T1VSLUFMTE9UTy1LRVkifQ==",
);

/// The link that adds Alloto to this client, for a client that takes one.
pub fn import_link(client: ClientId) -> Option<&'static str> {
    (client.as_str() == "cherry-studio").then_some(CHERRY_STUDIO)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut bits, mut held) = (0u32, 0);
        for byte in text.bytes().filter(|byte| *byte != b'=') {
            let value = ALPHABET
                .iter()
                .position(|letter| *letter == byte)
                .expect("Base64 letter");
            bits = bits << 6 | value as u32;
            held += 6;
            if held >= 8 {
                held -= 8;
                out.push((bits >> held) as u8);
                bits &= (1 << held) - 1;
            }
        }
        out
    }

    #[test]
    fn cherry_studio_link_adds_alloto_with_a_placeholder_key() {
        let link = import_link(ClientId::from_static("cherry-studio")).expect("link");
        let data = link
            .strip_prefix("cherrystudio://providers/api-keys?v=1&data=")
            .expect("Cherry Studio's import address");
        // Cherry Studio swaps these letters for others before decoding.
        assert!(!data.contains(['+', '/', '-', '_']));
        let address = alloto_core::models::Endpoint::production().v1();
        assert_eq!(
            String::from_utf8(decode(data)).expect("text"),
            format!(
                r#"{{"id":"alloto","name":"Alloto","type":"openai","baseUrl":"{address}","apiKey":"{KEY_PLACEHOLDER}"}}"#
            )
        );
        assert!(!KEY_PLACEHOLDER.starts_with("sk-"));
    }

    #[test]
    fn only_cherry_studio_takes_a_link() {
        let takers: Vec<_> = ClientId::all()
            .filter(|client| import_link(*client).is_some())
            .collect();
        assert_eq!(takers, [ClientId::from_static("cherry-studio")]);
    }
}
