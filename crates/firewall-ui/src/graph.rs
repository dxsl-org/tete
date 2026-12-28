use std::cell::{Cell, RefCell};
use std::rc::Rc;

use firewall_ipc::{format_bytes, format_rate, BandwidthRing, HourlyBucketPoint};
use lipos::prelude::widget::*;

use crate::i18n::{format_graph_legend, tr, Lang};
use crate::theme::palette;

/// Build the 60 FPS real-time dual-series Upload/Download bandwidth graph using
/// Lipos `Drawing` with translucent area fill, dynamic Y-axis scaling, and
/// interactive hover crosshair inspection.
pub fn build_realtime_bandwidth_graph(
    ring: Rc<RefCell<BandwidthRing>>,
    tick: &Signal<u64>,
    lang: &Signal<Lang>,
) -> Drawing {
    let hover_x: Rc<Cell<Option<f32>>> = Rc::new(Cell::new(None));
    let hover_paint = Rc::clone(&hover_x);
    let lang_paint = lang.clone();

    Drawing::new(move |cx, bounds| {
        if bounds.w <= 2.0 || bounds.h <= 2.0 {
            return;
        }
        let l = *lang_paint.get();
        let s = tr(l);
        let r = ring.borrow();
        let (ml, mr, mt, mb) = (74.0f32, 16.0f32, 26.0f32, 22.0f32);
        let plot = Rect::new(
            bounds.x + ml,
            bounds.y + mt,
            (bounds.w - ml - mr).max(16.0),
            (bounds.h - mt - mb).max(16.0),
        );

        // Plot surface background & border
        cx.canvas
            .fill_round_rect(bounds, Radii::all(8.0), &Paint::Solid(palette::BG_PLOT));
        cx.canvas.stroke_round_rect(
            bounds,
            Radii::all(8.0),
            1.0,
            &Paint::Solid(palette::BORDER_SUBTLE),
        );

        let peak = r.peak_bps();

        // Horizontal gridlines & Y-axis rate labels
        for i in 0..=4 {
            let frac = i as f32 / 4.0;
            let gy = plot.y + plot.h * (1.0 - frac);
            cx.canvas.draw_line(
                Point::new(plot.x, gy),
                Point::new(plot.x + plot.w, gy),
                palette::GRID_LINE,
            );
            let label = format_rate((peak * frac) as u64);
            let lw = cx.measure(&label);
            cx.draw_text(
                Point::new(
                    (plot.x - lw - 8.0).max(bounds.x + 4.0),
                    gy - cx.line_height() * 0.5,
                ),
                &label,
                palette::TEXT_MUTED,
            );
        }

        // X-axis time markers
        let x_labels = ["-6s", "-4.5s", "-3s", "-1.5s", s.graph_now_label];
        for (i, lbl) in x_labels.iter().enumerate() {
            let t = i as f32 / 4.0;
            let gx = plot.x + plot.w * t;
            cx.canvas.draw_line(
                Point::new(gx, plot.y),
                Point::new(gx, plot.y + plot.h),
                Color::rgba(28, 38, 56, 120),
            );
            let lw = cx.measure(lbl);
            cx.draw_text(
                Point::new(
                    (gx - lw * 0.5).clamp(plot.x, (plot.x + plot.w - lw).max(plot.x)),
                    plot.y + plot.h + 4.0,
                ),
                lbl,
                palette::TEXT_MUTED,
            );
        }

        // Draw translucent column fills + crisp 2px polylines for Download (RX) & Upload (TX)
        let n = r.len();
        if n >= 2 {
            let step_x = plot.w / (n - 1) as f32;
            let bar_w = step_x.max(1.0);
            let mut prev_rx: Option<Point> = None;
            let mut prev_tx: Option<Point> = None;

            for (i, sample) in r.iter().enumerate() {
                let x = plot.x + i as f32 * step_x;
                let rx_norm = (sample.rx_bps / peak).clamp(0.0, 1.0);
                let tx_norm = (sample.tx_bps / peak).clamp(0.0, 1.0);
                let rx_y = plot.y + plot.h * (1.0 - rx_norm);
                let tx_y = plot.y + plot.h * (1.0 - tx_norm);

                if rx_norm > 0.002 {
                    cx.canvas.fill_rect(
                        Rect::new(x, rx_y, bar_w, (plot.y + plot.h - rx_y).max(0.0)),
                        palette::CYAN_RX_FILL,
                    );
                }
                if tx_norm > 0.002 {
                    cx.canvas.fill_rect(
                        Rect::new(x, tx_y, bar_w, (plot.y + plot.h - tx_y).max(0.0)),
                        palette::EMERALD_TX_FILL,
                    );
                }

                let cur_rx = Point::new(x, rx_y);
                let cur_tx = Point::new(x, tx_y);
                if let Some(p) = prev_rx {
                    cx.canvas.stroke_line(p, cur_rx, 2.0, palette::CYAN_RX);
                }
                if let Some(p) = prev_tx {
                    cx.canvas.stroke_line(p, cur_tx, 1.8, palette::EMERALD_TX);
                }
                prev_rx = Some(cur_rx);
                prev_tx = Some(cur_tx);
            }
        }

        // Top header bar inside canvas: Legend + Peak indicator
        cx.draw_text(
            Point::new(plot.x, bounds.y + 6.0),
            s.graph_realtime_title,
            palette::TEXT_SECONDARY,
        );
        let legend = format_graph_legend(l, peak as u64);
        let legend_w = cx.measure(&legend);
        cx.draw_text(
            Point::new(
                (plot.x + plot.w - legend_w).max(plot.x + 180.0),
                bounds.y + 6.0,
            ),
            &legend,
            palette::TEXT_SECONDARY,
        );

        // Hover crosshair inspection
        if let Some(hx) = hover_paint.get() {
            if hx >= plot.x && hx <= plot.x + plot.w {
                let ratio = (hx - plot.x) / plot.w;
                if let Some((_, sample)) = r.sample_at_ratio(ratio) {
                    cx.canvas.draw_line(
                        Point::new(hx, plot.y),
                        Point::new(hx, plot.y + plot.h),
                        palette::AMBER_ALERT,
                    );
                    let tip = format!(
                        "↓ {}   ↑ {}",
                        format_rate(sample.rx_bps as u64),
                        format_rate(sample.tx_bps as u64)
                    );
                    let tw = cx.measure(&tip) + 16.0;
                    let th = cx.line_height() + 10.0;
                    let tx = (hx + 10.0)
                        .min(plot.x + plot.w - tw - 4.0)
                        .max(plot.x + 4.0);
                    let ty = plot.y + 8.0;
                    let box_rect = Rect::new(tx, ty, tw, th);
                    cx.canvas.fill_round_rect(
                        box_rect,
                        Radii::all(5.0),
                        &Paint::Solid(palette::BG_ELEVATED),
                    );
                    cx.canvas.stroke_round_rect(
                        box_rect,
                        Radii::all(5.0),
                        1.0,
                        &Paint::Solid(palette::BORDER_SUBTLE),
                    );
                    cx.draw_text(Point::new(tx + 8.0, ty + 5.0), &tip, palette::TEXT_PRIMARY);
                }
            }
        }
    })
    .height(176.0)
    .redraw(tick)
    .redraw(lang)
    .on_event(move |ev, bounds, cx| match ev {
        Event::MouseMove { pos } => {
            let next = if bounds.contains(*pos) {
                Some(pos.x)
            } else {
                None
            };
            if hover_x.get() != next {
                hover_x.set(next);
                cx.repaint(bounds);
            }
            false
        }
        _ => false,
    })
}

/// Build the hourly/daily traffic history stacked bar chart for Today / 7 Days / 30 Days.
pub fn build_history_bar_chart(
    buckets: Rc<RefCell<Vec<HourlyBucketPoint>>>,
    tick: &Signal<u64>,
    lang: &Signal<Lang>,
) -> Drawing {
    let lang_paint = lang.clone();
    Drawing::new(move |cx, bounds| {
        if bounds.w <= 2.0 || bounds.h <= 2.0 {
            return;
        }
        let l = *lang_paint.get();
        let s = tr(l);
        let data = buckets.borrow();
        let (ml, mr, mt, mb) = (74.0f32, 16.0f32, 24.0f32, 24.0f32);
        let plot = Rect::new(
            bounds.x + ml,
            bounds.y + mt,
            (bounds.w - ml - mr).max(16.0),
            (bounds.h - mt - mb).max(16.0),
        );

        cx.canvas
            .fill_round_rect(bounds, Radii::all(8.0), &Paint::Solid(palette::BG_PLOT));
        cx.canvas.stroke_round_rect(
            bounds,
            Radii::all(8.0),
            1.0,
            &Paint::Solid(palette::BORDER_SUBTLE),
        );

        cx.draw_text(
            Point::new(plot.x, bounds.y + 5.0),
            s.graph_history_title,
            palette::TEXT_SECONDARY,
        );

        if data.is_empty() {
            let msg = s.graph_history_empty;
            let mw = cx.measure(msg);
            cx.draw_text(
                Point::new(
                    plot.x + (plot.w - mw).max(0.0) * 0.5,
                    plot.y + plot.h * 0.5 - cx.line_height() * 0.5,
                ),
                msg,
                palette::TEXT_MUTED,
            );
            return;
        }

        let peak = data
            .iter()
            .map(|b| b.rx_bytes.saturating_add(b.tx_bytes))
            .max()
            .unwrap_or(1024)
            .max(1024) as f32;

        for i in 0..=3 {
            let frac = i as f32 / 3.0;
            let gy = plot.y + plot.h * (1.0 - frac);
            cx.canvas.draw_line(
                Point::new(plot.x, gy),
                Point::new(plot.x + plot.w, gy),
                palette::GRID_LINE,
            );
            let lbl = format_bytes((peak * frac) as u64);
            let lw = cx.measure(&lbl);
            cx.draw_text(
                Point::new(
                    (plot.x - lw - 8.0).max(bounds.x + 4.0),
                    gy - cx.line_height() * 0.5,
                ),
                &lbl,
                palette::TEXT_MUTED,
            );
        }

        let count = data.len().max(1);
        let slot_w = plot.w / count as f32;
        let bar_w = (slot_w * 0.62).clamp(4.0, 36.0);
        let label_step = (count / 8).max(1);

        for (i, b) in data.iter().enumerate() {
            let x = plot.x + i as f32 * slot_w + (slot_w - bar_w) * 0.5;
            let rx_h = (b.rx_bytes as f32 / peak) * plot.h;
            let tx_h = (b.tx_bytes as f32 / peak) * plot.h;

            let rx_y = plot.y + plot.h - rx_h;
            if rx_h > 0.5 {
                cx.canvas.fill_round_rect(
                    Rect::new(x, rx_y, bar_w, rx_h),
                    Radii::all(2.0),
                    &Paint::Solid(palette::CYAN_RX),
                );
            }
            if tx_h > 0.5 {
                let tx_y = (rx_y - tx_h).max(plot.y);
                cx.canvas.fill_round_rect(
                    Rect::new(x, tx_y, bar_w, (rx_y - tx_y).max(0.0)),
                    Radii::all(2.0),
                    &Paint::Solid(palette::EMERALD_TX),
                );
            }

            if i % label_step == 0 || i == count - 1 {
                let lbl = if l == Lang::Vi && b.label == "Today" {
                    s.win_today
                } else {
                    b.label.as_str()
                };
                let lw = cx.measure(lbl);
                cx.draw_text(
                    Point::new(
                        (x + bar_w * 0.5 - lw * 0.5)
                            .clamp(plot.x, (plot.x + plot.w - lw).max(plot.x)),
                        plot.y + plot.h + 4.0,
                    ),
                    lbl,
                    palette::TEXT_MUTED,
                );
            }
        }
    })
    .height(152.0)
    .redraw(tick)
    .redraw(lang)
}
