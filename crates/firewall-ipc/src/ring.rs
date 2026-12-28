use std::collections::VecDeque;

/// One rendered frame sample in the 60 FPS bandwidth graph.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BandwidthSample {
    pub rx_bps: f32,
    pub tx_bps: f32,
}

/// Fixed-capacity 60 FPS ring buffer with smooth EMA interpolation between
/// coarser network telemetry ticks (e.g. 250ms–500ms) so the graph scrolls
/// fluidly at 60 FPS without stair-stepping.
#[derive(Debug, Clone)]
pub struct BandwidthRing {
    capacity: usize,
    samples: VecDeque<BandwidthSample>,
    target_rx: f32,
    target_tx: f32,
    current_rx: f32,
    current_tx: f32,
    alpha: f32,
}

impl BandwidthRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        let mut samples = VecDeque::with_capacity(cap);
        for _ in 0..cap {
            samples.push_back(BandwidthSample::default());
        }
        Self {
            capacity: cap,
            samples,
            target_rx: 0.0,
            target_tx: 0.0,
            current_rx: 0.0,
            current_tx: 0.0,
            alpha: 0.22,
        }
    }

    /// Update the latest measured throughput target from a telemetry tick.
    pub fn set_target(&mut self, rx_bps: u64, tx_bps: u64) {
        self.target_rx = rx_bps as f32;
        self.target_tx = tx_bps as f32;
    }

    /// Advance the ring buffer by one 60 FPS visual frame (16.6ms).
    pub fn advance_frame(&mut self) {
        self.current_rx += (self.target_rx - self.current_rx) * self.alpha;
        self.current_tx += (self.target_tx - self.current_tx) * self.alpha;
        if self.current_rx < 1.0 && self.target_rx == 0.0 {
            self.current_rx = 0.0;
        }
        if self.current_tx < 1.0 && self.target_tx == 0.0 {
            self.current_tx = 0.0;
        }

        if self.samples.len() >= self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(BandwidthSample {
            rx_bps: self.current_rx,
            tx_bps: self.current_tx,
        });
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<BandwidthSample> {
        self.samples.get(index).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = BandwidthSample> + '_ {
        self.samples.iter().copied()
    }

    /// Peak bytes/sec across both RX and TX in the current window, with a minimum
    /// floor so the Y-axis stays readable even when idle.
    pub fn peak_bps(&self) -> f32 {
        let mut peak = 0.0f32;
        for s in &self.samples {
            peak = peak.max(s.rx_bps).max(s.tx_bps);
        }
        // Minimum Y-axis scale of 10 KB/s so idle graphs have clean gridlines.
        peak.max(10_240.0)
    }

    /// Map a normalized horizontal cursor ratio `t` in `[0.0, 1.0]` to a sample.
    pub fn sample_at_ratio(&self, t: f32) -> Option<(usize, BandwidthSample)> {
        if !t.is_finite() || self.samples.is_empty() {
            return None;
        }
        let clamped = t.clamp(0.0, 1.0);
        let idx = ((clamped * (self.samples.len() - 1) as f32).round() as usize)
            .min(self.samples.len() - 1);
        self.samples.get(idx).copied().map(|s| (idx, s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_interpolates_smoothly_and_preserves_capacity() {
        let mut ring = BandwidthRing::new(60);
        assert_eq!(ring.len(), 60);
        assert_eq!(ring.peak_bps(), 10_240.0);

        ring.set_target(100_000, 50_000);
        for _ in 0..30 {
            ring.advance_frame();
        }
        assert_eq!(ring.len(), 60);
        let last = ring.get(59).unwrap();
        assert!(last.rx_bps > 95_000.0 && last.rx_bps <= 100_000.0);
        assert!(last.tx_bps > 47_500.0 && last.tx_bps <= 50_000.0);
        assert!(ring.peak_bps() >= last.rx_bps);

        let (idx, hovered) = ring.sample_at_ratio(1.0).unwrap();
        assert_eq!(idx, 59);
        assert_eq!(hovered, last);
        assert_eq!(ring.sample_at_ratio(f32::NAN), None);
        assert_eq!(ring.sample_at_ratio(f32::INFINITY), None);
    }
}
