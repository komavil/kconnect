//! Générateur de mots de passe (aléa système, tirage sans biais par rejet).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassgenOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Exclut les caractères ambigus (0 O o 1 l I |).
    pub no_ambiguous: bool,
}

impl Default for PassgenOptions {
    fn default() -> Self {
        Self { length: 24, lower: true, upper: true, digits: true, symbols: true, no_ambiguous: true }
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{}~";
const AMBIGUOUS: &str = "0Oo1lI|";

fn uniform(n: usize) -> usize {
    // rejet pour éviter le biais du modulo
    let n32 = n as u32;
    let zone = u32::MAX - (u32::MAX % n32);
    loop {
        let v = getrandom::u32().expect("aléa système");
        if v < zone {
            return (v % n32) as usize;
        }
    }
}

/// Génère un mot de passe contenant au moins un caractère de chaque classe choisie.
pub fn generate(o: &PassgenOptions) -> String {
    let filt = |s: &str| -> Vec<char> { s.chars().filter(|c| !(o.no_ambiguous && AMBIGUOUS.contains(*c))).collect() };
    let mut classes: Vec<Vec<char>> = vec![];
    if o.lower {
        classes.push(filt(LOWER));
    }
    if o.upper {
        classes.push(filt(UPPER));
    }
    if o.digits {
        classes.push(filt(DIGITS));
    }
    if o.symbols {
        classes.push(filt(SYMBOLS));
    }
    if classes.is_empty() {
        classes.push(filt(LOWER));
    }
    let all: Vec<char> = classes.concat();
    let len = o.length.max(classes.len()).max(4);
    let mut out: Vec<char> = classes.iter().map(|c| c[uniform(c.len())]).collect();
    while out.len() < len {
        out.push(all[uniform(all.len())]);
    }
    // mélange de Fisher-Yates
    for i in (1..out.len()).rev() {
        let j = uniform(i + 1);
        out.swap(i, j);
    }
    out.into_iter().collect()
}

/// Entropie approximative en bits.
pub fn entropy_bits(o: &PassgenOptions) -> f64 {
    let mut n = 0usize;
    for (on, s) in [(o.lower, LOWER), (o.upper, UPPER), (o.digits, DIGITS), (o.symbols, SYMBOLS)] {
        if on {
            n += s.chars().filter(|c| !(o.no_ambiguous && AMBIGUOUS.contains(*c))).count();
        }
    }
    (o.length as f64) * (n.max(1) as f64).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_and_length() {
        let o = PassgenOptions::default();
        for _ in 0..200 {
            let p = generate(&o);
            assert_eq!(p.chars().count(), 24);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        }
        let d = PassgenOptions { symbols: false, upper: false, lower: false, length: 8, ..o };
        assert!(generate(&d).chars().all(|c| c.is_ascii_digit()));
        assert!(entropy_bits(&o) > 140.0);
        assert_ne!(generate(&o), generate(&o));
    }
}
