//! Stage-3 behavioural embedding model (1D-CNN + Bi-GRU) executed with ONNX
//! Runtime on one CPU thread. Input `[1, T, 56]` window-vector sequence,
//! output `[1, E]` embedding. The model file is produced by
//! `tools/train_embedding.py` from the owner's own exported windows.

use cadence_core::ml::features::FEATURE_DIM;
use cadence_core::ml::trust_engine::Embedder;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use std::path::Path;
use std::time::Instant;

pub struct OnnxEmbedder {
    session: Session,
    seq_len: usize,
    input_name: String,
    last_latency_us: u64,
}

impl OnnxEmbedder {
    pub fn load(path: &Path) -> Result<Self, String> {
        let _ = ort::init().with_name("cadence-guard").commit();
        let session = Session::builder()
            .and_then(|b| b.with_optimization_level(GraphOptimizationLevel::Level3))
            .and_then(|b| b.with_intra_threads(1))
            .and_then(|b| b.with_inter_threads(1))
            .and_then(|b| b.commit_from_file(path))
            .map_err(|e| format!("loading {}: {e}", path.display()))?;
        let input = session.inputs.first().ok_or("model has no inputs")?;
        let shape = input.input_type.tensor_shape().ok_or("model input is not a tensor")?;
        if shape.len() != 3 {
            return Err(format!("expected input rank 3 [1,T,{FEATURE_DIM}], got {shape:?}"));
        }
        let t = shape[1];
        let f = shape[2];
        if f > 0 && f as usize != FEATURE_DIM {
            return Err(format!("model expects {f} features, engine produces {FEATURE_DIM}"));
        }
        let seq_len = if t > 0 { t as usize } else { 12 };
        Ok(Self { input_name: input.name.clone(), session, seq_len, last_latency_us: 0 })
    }

}

impl Embedder for OnnxEmbedder {
    fn seq_len(&self) -> usize {
        self.seq_len
    }

    fn embed(&mut self, seq: &[Vec<f32>]) -> Result<Vec<f32>, String> {
        let t0 = Instant::now();
        let mut flat = Vec::with_capacity(self.seq_len * FEATURE_DIM);
        for v in seq.iter().take(self.seq_len) {
            flat.extend_from_slice(&v[..FEATURE_DIM]);
        }
        let tensor = Tensor::from_array(([1usize, self.seq_len, FEATURE_DIM], flat)).map_err(|e| e.to_string())?;
        let outputs = self
            .session
            .run(ort::inputs![self.input_name.as_str() => tensor])
            .map_err(|e| format!("inference: {e}"))?;
        let (_, data) = outputs[0].try_extract_tensor::<f32>().map_err(|e| e.to_string())?;
        let out = data.to_vec();
        self.last_latency_us = t0.elapsed().as_micros() as u64;
        if self.last_latency_us > 5_000 {
            tracing::warn!(latency_us = self.last_latency_us, "embedding inference exceeded 5 ms budget");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run with: CADENCE_TEST_ONNX=model.onnx ORT_DYLIB_PATH=libonnxruntime.so cargo test -- --ignored
    #[test]
    #[ignore]
    fn loads_and_runs_exported_model() {
        let path = std::env::var("CADENCE_TEST_ONNX").expect("set CADENCE_TEST_ONNX");
        let mut e = OnnxEmbedder::load(Path::new(&path)).unwrap();
        let mut seq: Vec<Vec<f32>> = (0..e.seq_len()).map(|i| vec![0.1 * i as f32; FEATURE_DIM]).collect();
        seq[0][7] = f32::NAN; // unknown feature must not poison the embedding
        let first = e.embed(&seq).unwrap();
        assert_eq!(first.len(), 64);
        assert!(first.iter().all(|x| x.is_finite()));
        let norm: f32 = first.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-3, "embedding not L2-normalised: {norm}");
        let mut worst = 0;
        for _ in 0..100 {
            e.embed(&seq).unwrap();
            worst = worst.max(e.last_latency_us);
        }
        println!("seq_len={} worst latency over 100 runs: {worst} µs", e.seq_len());
        assert!(worst < 5_000, "inference over 5 ms budget: {worst} µs");
    }
}
