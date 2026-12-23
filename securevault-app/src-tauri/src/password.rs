//! Password generator for SecureVault
//! Generates cryptographically secure passwords with configurable complexity

use rand::{rngs::OsRng, seq::SliceRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Character sets for password generation
const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SPECIAL: &[u8] = b"!@#$%^&*()_+-=[]{}|;:,.<>?";
const AMBIGUOUS: &[u8] = b"0O1lI";

/// Curated 256-word Diceware-style wordlist (exactly 8 bits of entropy per random word)
const WORDLIST: &[&str] = &[
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple",
    "apron", "arbor", "arrow", "aspen", "atlas", "attic", "audio", "autumn",
    "badge", "bagel", "baker", "bamboo", "banjo", "barge", "basil", "basin",
    "beach", "beech", "berry", "bison", "blade", "blaze", "bloom", "board",
    "bough", "boxer", "braid", "brass", "breeze", "brick", "brook", "brush",
    "cabin", "cable", "cacao", "cairn", "camel", "canal", "canoe", "caper",
    "cargo", "carob", "cedar", "cello", "chalk", "charm", "chart", "chase",
    "chess", "chime", "cider", "cinder", "citrus", "clasp", "cliff", "cloak",
    "clock", "cloud", "clover", "coach", "coast", "cobra", "cocoa", "comet",
    "coral", "couch", "crane", "creek", "crest", "crisp", "crown", "crumb",
    "daisy", "dance", "delta", "depot", "derby", "diner", "dingo", "diver",
    "dodge", "donor", "draft", "drake", "drift", "drill", "drone", "druid",
    "eagle", "earth", "ebony", "edger", "egret", "elbow", "elder", "ember",
    "entry", "epoch", "equip", "essay", "fable", "facet", "fairy", "falcon",
    "feast", "ferry", "fiber", "field", "finch", "fjord", "flame", "flask",
    "flint", "flora", "flute", "focus", "forge", "foyer", "frame", "frost",
    "gable", "gavel", "gecko", "giant", "ginger", "glade", "glaze", "gleam",
    "glide", "globe", "gnome", "goose", "grain", "grape", "graph", "grove",
    "guild", "gully", "harbor", "haven", "hazel", "hearth", "hedge", "helix",
    "heron", "hiker", "holly", "honey", "horse", "hound", "hover", "hyena",
    "icing", "igloo", "image", "index", "indigo", "inlet", "ivory", "jaunt",
    "jelly", "jewel", "joker", "jolly", "joust", "jumbo", "kayak", "kebab",
    "kestrel", "kettle", "khaki", "knoll", "koala", "label", "ladle", "lagoon",
    "lance", "larch", "laser", "latch", "laurel", "ledge", "lemon", "lemur",
    "lilac", "linen", "llama", "lodge", "lotus", "lunar", "lynx", "lyric",
    "macaw", "mango", "manor", "maple", "marsh", "mason", "medal", "melon",
    "merit", "metro", "midge", "miner", "mirth", "mocha", "moose", "mossy",
    "mural", "nacre", "nanny", "navel", "nectar", "nerve", "nexus", "niche",
    "noble", "north", "notch", "novel", "nudge", "nutmeg", "oasis", "oboe",
    "ocean", "ochre", "olive", "omega", "onion", "onyx", "opera", "orbit",
    "orchid", "otter", "ounce", "ovary", "oxide", "ozone", "panda", "panel",
    "pansy", "paper", "parka", "peach", "pearl", "pebble", "pecan", "pedal",
];

/// Diceware passphrase generation options
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseOptions {
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            word_count: 6,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        }
    }
}

/// Generate a cryptographically random Diceware-style passphrase + its exact bit entropy
pub fn generate_passphrase(options: &PassphraseOptions) -> (String, f64) {
    let count = options.word_count.clamp(4, 12);
    let mut words: Vec<String> = Vec::with_capacity(count);

    for _ in 0..count {
        let raw = *WORDLIST.choose(&mut OsRng).unwrap_or(&"amber");
        if options.capitalize {
            let mut chars = raw.chars();
            let cap = match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            };
            words.push(cap);
        } else {
            words.push(raw.to_string());
        }
    }

    let mut entropy = (count as f64) * (WORDLIST.len() as f64).log2();

    if options.include_number {
        let mut digit_buf = [0u8; 2];
        rand::RngCore::fill_bytes(&mut OsRng, &mut digit_buf);
        let num = u16::from_le_bytes(digit_buf) % 100;
        let idx = (digit_buf[0] as usize) % words.len();
        words[idx].push_str(&format!("{:02}", num));
        entropy += (100f64).log2();
    }

    let sep = if options.separator.is_empty() {
        "-"
    } else {
        options.separator.as_str()
    };

    (words.join(sep), entropy)
}

/// Password generation options
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordOptions {
    /// Password length (8-128)
    pub length: usize,
    /// Include lowercase letters
    pub lowercase: bool,
    /// Include uppercase letters
    pub uppercase: bool,
    /// Include digits
    pub digits: bool,
    /// Include special characters
    pub special: bool,
    /// Exclude ambiguous characters (0, O, 1, l, I)
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            special: true,
            exclude_ambiguous: true,
        }
    }
}

impl PasswordOptions {
    /// Create maximum security options
    pub fn max_security() -> Self {
        Self {
            length: 32,
            lowercase: true,
            uppercase: true,
            digits: true,
            special: true,
            exclude_ambiguous: false,
        }
    }
}

/// Password strength rating
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

/// Calculate password entropy in bits, accounting for UTF-8 character count and repetition
pub fn calculate_entropy(password: &str) -> f64 {
    let char_count = password.chars().count();
    if char_count == 0 {
        return 0.0;
    }

    let mut charset_size = 0usize;
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_special = false;
    let mut unique_chars = HashSet::new();

    for c in password.chars() {
        unique_chars.insert(c);
        if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if !c.is_whitespace() {
            has_special = true;
        }
    }

    // Repeated single character has zero practical entropy
    if unique_chars.len() <= 1 {
        return 0.0;
    }

    if has_lower {
        charset_size += 26;
    }
    if has_upper {
        charset_size += 26;
    }
    if has_digit {
        charset_size += 10;
    }
    if has_special {
        charset_size += 32;
    }

    if charset_size == 0 {
        return 0.0;
    }

    let raw_entropy = char_count as f64 * (charset_size as f64).log2();
    let expected_unique = (char_count as f64).min(16.0);
    let diversity_factor = (unique_chars.len() as f64 / expected_unique).min(1.0);

    raw_entropy * diversity_factor
}

/// Evaluate password strength based on entropy
pub fn evaluate_strength(password: &str) -> PasswordStrength {
    let entropy = calculate_entropy(password);

    if entropy < 40.0 {
        PasswordStrength::Weak
    } else if entropy < 60.0 {
        PasswordStrength::Fair
    } else if entropy < 80.0 {
        PasswordStrength::Strong
    } else {
        PasswordStrength::VeryStrong
    }
}

/// Generate a cryptographically secure password
pub fn generate_password(options: &PasswordOptions) -> String {
    let length = options.length.clamp(8, 128);

    // Build character pool
    let mut pool: Vec<u8> = Vec::new();
    let mut required: Vec<u8> = Vec::new();

    if options.lowercase {
        let chars: Vec<u8> = if options.exclude_ambiguous {
            LOWERCASE.iter().filter(|c| !AMBIGUOUS.contains(c)).copied().collect()
        } else {
            LOWERCASE.to_vec()
        };
        if let Some(&c) = chars.choose(&mut OsRng) {
            required.push(c);
        }
        pool.extend(&chars);
    }

    if options.uppercase {
        let chars: Vec<u8> = if options.exclude_ambiguous {
            UPPERCASE.iter().filter(|c| !AMBIGUOUS.contains(c)).copied().collect()
        } else {
            UPPERCASE.to_vec()
        };
        if let Some(&c) = chars.choose(&mut OsRng) {
            required.push(c);
        }
        pool.extend(&chars);
    }

    if options.digits {
        let chars: Vec<u8> = if options.exclude_ambiguous {
            DIGITS.iter().filter(|c| !AMBIGUOUS.contains(c)).copied().collect()
        } else {
            DIGITS.to_vec()
        };
        if let Some(&c) = chars.choose(&mut OsRng) {
            required.push(c);
        }
        pool.extend(&chars);
    }

    if options.special {
        if let Some(&c) = SPECIAL.choose(&mut OsRng) {
            required.push(c);
        }
        pool.extend(SPECIAL);
    }

    if pool.is_empty() {
        // Fallback to alphanumeric if nothing selected
        pool.extend(LOWERCASE);
        pool.extend(UPPERCASE);
        pool.extend(DIGITS);
    }

    // Generate password
    let remaining_length = length.saturating_sub(required.len());
    let mut password: Vec<u8> = required;

    for _ in 0..remaining_length {
        if let Some(&c) = pool.choose(&mut OsRng) {
            password.push(c);
        }
    }

    // Shuffle to randomize positions of required characters
    password.shuffle(&mut OsRng);

    // All character pools are strictly ASCII bytes, so UTF-8 conversion is infallible
    String::from_utf8(password).expect("ASCII password pool must produce valid UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_password() {
        let options = PasswordOptions::default();
        let password = generate_password(&options);

        assert_eq!(password.len(), 24);
        assert!(password.chars().any(|c| c.is_ascii_lowercase()));
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_max_security_password() {
        let options = PasswordOptions::max_security();
        let password = generate_password(&options);

        assert_eq!(password.len(), 32);
        let strength = evaluate_strength(&password);
        assert_eq!(strength, PasswordStrength::VeryStrong);
    }

    #[test]
    fn test_password_uniqueness() {
        let options = PasswordOptions::default();
        let passwords: Vec<String> = (0..100).map(|_| generate_password(&options)).collect();

        let mut unique = passwords.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), passwords.len());
    }

    #[test]
    fn test_exclude_ambiguous() {
        let options = PasswordOptions {
            length: 100,
            lowercase: true,
            uppercase: true,
            digits: true,
            special: false,
            exclude_ambiguous: true,
        };

        let password = generate_password(&options);
        assert!(!password.contains('0'));
        assert!(!password.contains('O'));
        assert!(!password.contains('1'));
        assert!(!password.contains('l'));
        assert!(!password.contains('I'));
    }

    #[test]
    fn test_entropy_calculation() {
        // All lowercase, 8 unique chars = 8 * log2(26) ≈ 37.6 bits
        let entropy = calculate_entropy("abcdefgh");
        assert!(entropy > 37.0 && entropy < 38.0);

        // Mixed case + digits + special, 16 chars = high entropy
        let entropy = calculate_entropy("Abc123!@#XyzQwe!");
        assert!(entropy > 90.0);

        // Repeated characters must score Weak / 0 bits
        assert_eq!(calculate_entropy("11111111111111111111"), 0.0);
        assert_eq!(evaluate_strength("11111111111111111111"), PasswordStrength::Weak);
        assert_eq!(evaluate_strength("abababababababab"), PasswordStrength::Weak);
    }

    #[test]
    fn test_passphrase_generation() {
        let opts = PassphraseOptions::default();
        let (phrase, entropy) = generate_passphrase(&opts);
        assert_eq!(phrase.split('-').count(), 6);
        // 6 words * 8 bits + 2-digit number (~6.64 bits) ≈ 54.6 bits
        assert!(entropy > 54.0);
        assert_eq!(WORDLIST.len(), 256);
    }
}
