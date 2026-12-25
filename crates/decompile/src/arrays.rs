//! Which combinations of settings to try, when trying them all is too much: orthogonal arrays,
//! as Taguchi used them. Every pair of settings meets in every combination equally often, or
//! nearly so, so each setting's effect can be told from the averages.

use std::collections::BTreeMap;

/// A square of ones and minus ones whose rows are all at right angles, of a size that's four
/// times a number: by doubling, or from the squares of a prime.
fn hadamard(n: usize) -> Option<Vec<Vec<bool>>> {
    if n == 1 {
        return Some(vec![vec![true]]);
    }
    if n == 2 || n.is_multiple_of(8) || n == 4 {
        let half = hadamard(n / 2)?;
        let whole = |r: &Vec<bool>, turn: bool| r.iter().copied().chain(r.iter().map(|x| *x != turn)).collect::<Vec<_>>();
        return Some(half.iter().map(|r| whole(r, false)).chain(half.iter().map(|r| whole(r, true))).collect());
    }
    // Paley's way: a prime one less, three more than a multiple of four.
    let q = n - 1;
    let prime = q > 2 && (2..q).take_while(|d| d * d <= q).all(|d| !q.is_multiple_of(d));
    if !prime || q % 4 != 3 {
        return None;
    }
    let square = |x: usize| x != 0 && (1..q).any(|y| y * y % q == x);
    Some(
        (0..n)
            .map(|i| {
                (0..n)
                    .map(|j| match (i, j) {
                        // Each row turned so that it starts with a one: then every column has as many
                        // of both.
                        (0, _) | (_, 0) => true,
                        _ => i != j && !square((j + q - i) % q),
                    })
                    .collect()
            })
            .collect(),
    )
}

/// The columns of a table of `size` runs that each setting goes by, if there's room for all.
fn columns(choices: &[usize], size: usize) -> Option<Vec<Vec<usize>>> {
    // In a doubled square a column's number says which others it's the product of.
    let doubled = size.is_power_of_two();
    let mut used = vec![false; size];
    used[0] = true;
    let mut places: Vec<Vec<usize>> = vec![Vec::new(); choices.len()];
    let mut order: Vec<usize> = (0..choices.len()).collect();
    order.sort_by_key(|k| std::cmp::Reverse(choices[*k]));
    for k in order {
        let need = bits(choices[k]);
        for c in 1..size {
            if places[k].len() == need {
                break;
            }
            // With those it has, it takes up all their products.
            let own = &places[k];
            let product = |m: usize| own.iter().enumerate().filter(|(b, _)| m >> b & 1 == 1).fold(c, |x, (_, o)| x ^ o);
            let spans: Vec<usize> = if doubled { (0..1usize << own.len()).map(product).collect() } else { vec![c] };
            if spans.iter().all(|s| !used[*s]) {
                spans.iter().for_each(|s| used[*s] = true);
                places[k].push(c);
            }
        }
        if places[k].len() < need {
            return None;
        }
    }
    Some(places)
}

/// How many columns of two choices make up one of so many.
fn bits(n: usize) -> usize {
    (n.max(1) - 1).checked_ilog2().map_or(0, |b| b as usize + 1)
}

/// Runs that try settings with so many choices each: every row says which choice of each. The
/// first run has the first choice of all.
pub fn runs(choices: &[usize]) -> Vec<Vec<usize>> {
    let plain = choices.iter().all(|n| *n <= 2);
    // Only a doubled square has columns that go together for more than two choices.
    let sizes = (1..=256usize).map(|k| 4 * k).filter(|n| plain || n.is_power_of_two());
    let Some((table, places)) = sizes.filter_map(|n| columns(choices, n).and_then(|p| Some((hadamard(n)?, p)))).next() else { return Vec::new() };
    // A setting of three choices has a column of four, with one of them twice.
    let choice = |row: &Vec<bool>, n: usize, own: &Vec<usize>| own.iter().enumerate().fold(0, |v, (b, c)| v | usize::from(!row[*c]) << b) % n.max(1);
    table.iter().map(|row| choices.iter().zip(&places).map(|(n, own)| choice(row, *n, own)).collect()).collect()
}

/// How each choice of each setting did on average: for setting `k`, `out[k][choice]`.
pub fn effects(choices: &[usize], runs: &[Vec<usize>], results: &[f64]) -> Vec<Vec<f64>> {
    choices
        .iter()
        .enumerate()
        .map(|(k, n)| {
            let mut sums: BTreeMap<usize, (f64, u32)> = BTreeMap::new();
            for (r, v) in runs.iter().zip(results) {
                let e = sums.entry(r[k]).or_default();
                *e = (e.0 + v, e.1 + 1);
            }
            (0..*n).map(|c| sums.get(&c).map_or(0.0, |(s, m)| s / f64::from(*m))).collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::runs;
    use std::collections::BTreeMap;

    /// Any two settings meet in every combination of theirs, and as often for each where all
    /// have two or four choices.
    #[test]
    fn every_pair_of_choices_meets() {
        for choices in [vec![2; 3], vec![2; 7], vec![2; 11], vec![4, 2, 2, 2], vec![5, 2, 2, 3, 2, 2], vec![4, 4, 4], vec![2; 19]] {
            let all = runs(&choices);
            assert!(all.len() < choices.iter().product::<usize>().max(5) || choices.len() < 4, "{choices:?}: {}", all.len());
            assert!(all[0].iter().all(|c| *c == 0));
            for a in 0..choices.len() {
                for b in a + 1..choices.len() {
                    let mut met: BTreeMap<(usize, usize), u32> = BTreeMap::new();
                    for r in &all {
                        *met.entry((r[a], r[b])).or_default() += 1;
                    }
                    assert_eq!(met.len(), choices[a] * choices[b], "{choices:?} {a} {b}");
                    if [choices[a], choices[b]].iter().all(|n| n.is_power_of_two()) {
                        assert!(met.values().all(|n| Some(n) == met.values().next()), "{choices:?} {a} {b}");
                    }
                }
            }
        }
    }
}
