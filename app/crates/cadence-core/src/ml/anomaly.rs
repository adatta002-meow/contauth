//! Stage-2 one-class models trained locally on the owner's own windows:
//! a standard scaler, an Isolation Forest (Liu et al., 2008) and a Local
//! Outlier Factor (Breunig et al., 2000). Pure Rust, serialisable, no BLAS.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct XorShift64(u64);

impl XorShift64 {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    pub fn from_os() -> Self {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).expect("OS RNG unavailable");
        Self::new(u64::from_le_bytes(b))
    }
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    #[inline]
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    #[inline]
    pub fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandardScaler {
    pub mean: Vec<f32>,
    pub std: Vec<f32>,
}

impl StandardScaler {
    /// Per-feature mean/std over finite values only. The std is floored at
    /// 0.01 + 5 % of |mean| so features the owner is extremely consistent on do
    /// not turn tiny deviations into enormous z-scores.
    pub fn fit(data: &[Vec<f32>]) -> Self {
        let d = data[0].len();
        let mut mean = vec![0f32; d];
        let mut std = vec![1f32; d];
        for j in 0..d {
            let (mut n, mut s, mut ss) = (0f64, 0f64, 0f64);
            for row in data {
                let v = row[j];
                if v.is_finite() {
                    n += 1.0;
                    s += v as f64;
                    ss += (v as f64) * (v as f64);
                }
            }
            if n > 0.0 {
                let m = s / n;
                let var = (ss / n - m * m).max(0.0);
                mean[j] = m as f32;
                std[j] = (var.sqrt() as f32).max(0.01 + 0.05 * (m as f32).abs());
            }
        }
        Self { mean, std }
    }

    /// Standardise; unknown (non-finite) features map to 0 = the owner mean.
    pub fn transform(&self, x: &[f32]) -> Vec<f32> {
        x.iter()
            .zip(&self.mean)
            .zip(&self.std)
            .map(|((v, m), s)| if v.is_finite() { ((v - m) / s).clamp(-8.0, 8.0) } else { 0.0 })
            .collect()
    }
}

/// Average path length of an unsuccessful BST search over `n` points.
fn c_factor(n: usize) -> f32 {
    if n <= 1 {
        return 0.0;
    }
    if n == 2 {
        return 1.0;
    }
    let n = n as f32;
    2.0 * ((n - 1.0).ln() + 0.577_215_7) - 2.0 * (n - 1.0) / n
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Node {
    Split { feature: u16, threshold: f32, left: u32, right: u32 },
    Leaf { size: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ITree {
    nodes: Vec<Node>,
}

impl ITree {
    fn build(data: &[Vec<f32>], idx: &mut [usize], height_limit: usize, rng: &mut XorShift64) -> Self {
        let mut t = ITree { nodes: Vec::with_capacity(2 * idx.len()) };
        t.grow(data, idx, 0, height_limit, rng);
        t
    }

    fn grow(&mut self, data: &[Vec<f32>], idx: &mut [usize], depth: usize, limit: usize, rng: &mut XorShift64) -> u32 {
        let id = self.nodes.len() as u32;
        if depth >= limit || idx.len() <= 1 {
            self.nodes.push(Node::Leaf { size: idx.len() as u32 });
            return id;
        }
        let d = data[0].len();
        // Pick a feature with spread among these points (a few attempts).
        for _ in 0..8 {
            let f = rng.below(d);
            let (mut lo, mut hi) = (f32::MAX, f32::MIN);
            for &i in idx.iter() {
                let v = data[i][f];
                lo = lo.min(v);
                hi = hi.max(v);
            }
            if hi - lo > 1e-6 {
                let thr = lo + rng.unit() * (hi - lo);
                // Partition in place.
                let mut p = 0;
                for k in 0..idx.len() {
                    if data[idx[k]][f] < thr {
                        idx.swap(k, p);
                        p += 1;
                    }
                }
                if p == 0 || p == idx.len() {
                    continue;
                }
                self.nodes.push(Node::Leaf { size: 0 }); // placeholder, replaced below
                let (l, r) = idx.split_at_mut(p);
                let left = self.grow(data, l, depth + 1, limit, rng);
                let right = self.grow(data, r, depth + 1, limit, rng);
                self.nodes[id as usize] = Node::Split { feature: f as u16, threshold: thr, left, right };
                return id;
            }
        }
        self.nodes.push(Node::Leaf { size: idx.len() as u32 });
        id
    }

    fn path_length(&self, x: &[f32]) -> f32 {
        let mut node = 0usize;
        let mut depth = 0.0f32;
        loop {
            match self.nodes[node] {
                Node::Leaf { size } => return depth + c_factor(size as usize),
                Node::Split { feature, threshold, left, right } => {
                    node = if x[feature as usize] < threshold { left as usize } else { right as usize };
                    depth += 1.0;
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationForest {
    trees: Vec<ITree>,
    sample_size: usize,
}

impl IsolationForest {
    pub fn fit(data: &[Vec<f32>], n_trees: usize, sample_size: usize, rng: &mut XorShift64) -> Self {
        let psi = sample_size.min(data.len()).max(2);
        let limit = (psi as f32).log2().ceil() as usize;
        let trees = (0..n_trees)
            .map(|_| {
                let mut idx: Vec<usize> = (0..psi).map(|_| rng.below(data.len())).collect();
                ITree::build(data, &mut idx, limit, rng)
            })
            .collect();
        Self { trees, sample_size: psi }
    }

    /// Anomaly score in (0, 1]; ~0.5 normal, -> 1 anomalous.
    pub fn score(&self, x: &[f32]) -> f32 {
        let mean_h: f32 = self.trees.iter().map(|t| t.path_length(x)).sum::<f32>() / self.trees.len() as f32;
        2f32.powf(-mean_h / c_factor(self.sample_size))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lof {
    points: Vec<Vec<f32>>,
    k: usize,
    k_distance: Vec<f32>,
    lrd: Vec<f32>,
}

fn sq_dist(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| (x - y) * (x - y)).sum()
}

impl Lof {
    fn knn(points: &[Vec<f32>], q: &[f32], k: usize, skip: Option<usize>) -> Vec<(usize, f32)> {
        let mut best: Vec<(usize, f32)> = Vec::with_capacity(k + 1);
        for (i, p) in points.iter().enumerate() {
            if Some(i) == skip {
                continue;
            }
            let d = sq_dist(p, q);
            if best.len() < k || d < best[best.len() - 1].1 {
                let pos = best.partition_point(|e| e.1 <= d);
                best.insert(pos, (i, d));
                if best.len() > k {
                    best.pop();
                }
            }
        }
        best.into_iter().map(|(i, d)| (i, d.sqrt())).collect()
    }

    pub fn fit(points: Vec<Vec<f32>>, k: usize) -> Self {
        let k = k.min(points.len().saturating_sub(1)).max(1);
        let neigh: Vec<Vec<(usize, f32)>> = (0..points.len()).map(|i| Self::knn(&points, &points[i], k, Some(i))).collect();
        let k_distance: Vec<f32> = neigh.iter().map(|n| n.last().map(|e| e.1).unwrap_or(0.0)).collect();
        let lrd = neigh
            .iter()
            .map(|n| {
                let reach: f32 = n.iter().map(|&(j, d)| d.max(k_distance[j])).sum::<f32>() / n.len() as f32;
                1.0 / reach.max(1e-6)
            })
            .collect();
        Self { points, k, k_distance, lrd }
    }

    /// LOF of a new point (≈1 inlier, ≫1 outlier).
    pub fn score(&self, q: &[f32]) -> f32 {
        let n = Self::knn(&self.points, q, self.k, None);
        let reach: f32 = n.iter().map(|&(j, d)| d.max(self.k_distance[j])).sum::<f32>() / n.len() as f32;
        let lrd_q = 1.0 / reach.max(1e-6);
        let mean_lrd: f32 = n.iter().map(|&(j, _)| self.lrd[j]).sum::<f32>() / n.len() as f32;
        mean_lrd / lrd_q
    }
}

fn quantile(v: &mut [f32], q: f32) -> f32 {
    v.sort_by(|a, b| a.total_cmp(b));
    let i = ((v.len() - 1) as f32 * q).round() as usize;
    v[i]
}

/// Scaler + IF + LOF with calibration so each produces an anomaly in [0, 1].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyModels {
    pub scaler: StandardScaler,
    pub forest: IsolationForest,
    pub lof: Lof,
    if_lo: f32,
    if_hi: f32,
    lof_hi: f32,
    pub trained_on: usize,
}

impl AnomalyModels {
    pub const MIN_SAMPLES: usize = 64;

    pub fn train(data: &[Vec<f32>], rng: &mut XorShift64) -> Option<Self> {
        if data.len() < Self::MIN_SAMPLES {
            return None;
        }
        let scaler = StandardScaler::fit(data);
        let z: Vec<Vec<f32>> = data.iter().map(|r| scaler.transform(r)).collect();
        let forest = IsolationForest::fit(&z, 100, 256, rng);
        // LOF reference set: at most 1024 points (memory/latency bound).
        let lof_pts: Vec<Vec<f32>> = if z.len() > 1024 {
            (0..1024).map(|_| z[rng.below(z.len())].clone()).collect()
        } else {
            z.clone()
        };
        let lof = Lof::fit(lof_pts, 10);
        let mut if_scores: Vec<f32> = z.iter().map(|r| forest.score(r)).collect();
        let if_lo = quantile(&mut if_scores, 0.5);
        let if_hi = quantile(&mut if_scores, 0.995).max(if_lo + 0.02);
        let mut lof_scores: Vec<f32> = z.iter().step_by((z.len() / 512).max(1)).map(|r| lof.score(r)).collect();
        let lof_hi = quantile(&mut lof_scores, 0.995).max(1.2);
        Some(Self { scaler, forest, lof, if_lo, if_hi, lof_hi, trained_on: data.len() })
    }

    /// Owner-similarity in [0, 1] (1 = indistinguishable from training data).
    /// `mask[i] == true` replaces feature `i` with the owner mean (uninformative).
    pub fn similarity(&self, x: &[f32], mask: &[bool]) -> f32 {
        let mut z = self.scaler.transform(x);
        for (zi, &m) in z.iter_mut().zip(mask) {
            if m {
                *zi = 0.0;
            }
        }
        let a_if = ((self.forest.score(&z) - self.if_lo) / (self.if_hi - self.if_lo)).clamp(0.0, 1.5);
        let a_lof = ((self.lof.score(&z) - 1.0) / (self.lof_hi - 1.0)).clamp(0.0, 1.5);
        // Calibrated so that the owner's p99.5 maps to anomaly ≈1 -> similarity ≈0.35.
        let a = 0.5 * a_if + 0.5 * a_lof;
        (1.0 - 0.65 * a).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gauss(rng: &mut XorShift64) -> f32 {
        // Box–Muller
        let u1 = rng.unit().max(1e-7);
        let u2 = rng.unit();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f32::consts::PI * u2).cos()
    }

    #[test]
    fn separates_shifted_distribution() {
        let mut rng = XorShift64::new(42);
        let owner: Vec<Vec<f32>> =
            (0..600).map(|_| (0..12).map(|j| j as f32 * 0.1 + 0.2 * gauss(&mut rng)).collect()).collect();
        let m = AnomalyModels::train(&owner, &mut rng).unwrap();
        let mask = vec![false; 12];
        let inl: f32 = (0..100)
            .map(|_| {
                let x: Vec<f32> = (0..12).map(|j| j as f32 * 0.1 + 0.2 * gauss(&mut rng)).collect();
                m.similarity(&x, &mask)
            })
            .sum::<f32>()
            / 100.0;
        let out: f32 = (0..100)
            .map(|_| {
                let x: Vec<f32> = (0..12).map(|j| j as f32 * 0.1 + 0.9 + 0.2 * gauss(&mut rng)).collect();
                m.similarity(&x, &mask)
            })
            .sum::<f32>()
            / 100.0;
        assert!(inl > 0.75, "inlier similarity {inl}");
        assert!(out < 0.35, "outlier similarity {out}");
        // Unknown features are neutral, not anomalous.
        let mut partial: Vec<f32> = (0..12).map(|j| j as f32 * 0.1).collect();
        partial[3] = f32::NAN;
        partial[7] = f32::NAN;
        assert!(m.similarity(&partial, &mask) > 0.75);
        // Round-trips through serde.
        let s = serde_json::to_string(&m).unwrap();
        let m2: AnomalyModels = serde_json::from_str(&s).unwrap();
        let x = vec![0.5; 12];
        assert!((m.similarity(&x, &mask) - m2.similarity(&x, &mask)).abs() < 1e-6);
    }
}
