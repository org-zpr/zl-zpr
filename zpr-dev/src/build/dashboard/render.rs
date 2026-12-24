//! Draws a [`DashboardState`] with ratatui in the bpytop-style layout of
//! spec-003 §6, top to bottom: a top bar (identity, status, failure count,
//! clock, ETA), one gauge per selected phase, each skipped tier's reason in
//! full, the unit grid (one braille dot
//! per test result), the netns tiles with the running scripts' latest lines,
//! a strip naming every failure, the activity graph beside the "now" panel,
//! and the key hints. After `Done` a banner gives the verdict.
//!
//! The dashboard shrinks to fit: [`plan_layout`] drops the activity graph
//! (with the now panel), then the live lines, then the key hints, then
//! compacts the tiles, until the rest fits. The top bar, gauges, skip
//! reasons, unit grid and failures strip are never dropped, and long skip
//! reasons and failure names wrap rather than clip, so a skip stays
//! explained and a failure named at every supported size. Below 80×20 only an "enlarge the terminal" line is drawn.
//!
//! Drawing only reads the state; it never changes it, so a frame is a pure
//! function of the state, the instant and the animation tick.

use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph};

use super::state::{Cell, DashboardState, PhaseView, ScriptView};
use crate::build::progress::Phase;

/// Decoration only: borders, bar trails and pending marks. Too dark to read
/// as text on `BG`, so secondary text uses `GREY`.
const DIM: Color = Color::Rgb(70, 74, 90);
/// Ordinary text.
const FG: Color = Color::Rgb(200, 205, 220);
/// Failures.
const RED: Color = Color::Rgb(255, 90, 100);
/// Titles and running marks.
const ACCENT: Color = Color::Rgb(120, 200, 255);
/// A unit-grid character with no result yet.
const PENDING_CELL: Color = Color::Rgb(38, 40, 52);
/// Secondary text, and a skipped phase's gauge.
const GREY: Color = Color::Rgb(130, 134, 150);
/// Freshly reported unit results.
const WHITE: Color = Color::Rgb(255, 255, 255);
/// The background of every cell, so the palette reads the same on a light
/// terminal as on a dark one. Darker than every other colour above.
const BG: Color = Color::Rgb(18, 19, 26);

/// The colour stops of [`grad`]: green, blue, violet, pink.
const GRAD_STOPS: [(u8, u8, u8); 4] = [
    (80, 240, 150),
    (120, 200, 255),
    (200, 130, 255),
    (255, 120, 200),
];
/// The colour stops of [`heat`]: green, yellow, red.
const HEAT_STOPS: [(u8, u8, u8); 3] = [(80, 230, 120), (250, 220, 90), (255, 100, 90)];

/// The smallest terminal the dashboard lays out; below it only the
/// "enlarge the terminal" line is drawn.
const MIN_WIDTH: u16 = 80;
const MIN_HEIGHT: u16 = 20;
/// Rows of the top bar and of the phase gauges (a bordered line).
const TOP_BAR_ROWS: u16 = 1;
const GAUGE_ROWS: u16 = 3;
/// The fewest rows of the unit grid panel (one row of dots and borders).
const MIN_UNIT_PANEL_ROWS: u16 = 3;
/// The fewest rows of the activity and now panels; spare height goes there.
const MIN_BOTTOM_ROWS: u16 = 5;
/// The most running scripts whose latest line the netns panel shows.
const MAX_LIVE_LINES: usize = 4;
/// netns tiles per row.
const TILES_PER_ROW: usize = 3;
/// The most rows of the failures strip; more failures read `+N more`.
const MAX_FAILURE_ROWS: usize = 3;
/// How many of the latest unit results are drawn white.
const FRESH_RESULTS: usize = 24;
/// Characters of a tile's ` mm:ss` timer.
const TIMER_WIDTH: usize = 6;
/// Characters of a running netns tile's progress bar, at most.
const TILE_BAR_WIDTH: usize = 8;
/// Unit-test results per braille character.
const CELLS_PER_CHAR: usize = 8;
/// The braille dot of each of a character's eight cells, in cell order
/// (left column top to bottom, then right, then the bottom row).
const DOT_BITS: [u32; CELLS_PER_CHAR] = [0x01, 0x08, 0x02, 0x10, 0x04, 0x20, 0x40, 0x80];
/// The braille character with every dot set, and the one with none.
const FULL_BRAILLE: char = '⣿';
const BRAILLE_BASE: u32 = 0x2800;
/// Spinner frames, one per tick.
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
/// Activity bar heights, one eighth of a row each.
const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
/// Rows of the end-of-run banner (a double-bordered line).
const BANNER_ROWS: u16 = 3;
/// Ticks per cycle of the ALL GREEN banner's colour pulse.
const PULSE_TICKS: u64 = 40;

/// Which optional parts of the dashboard fit the terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutPlan {
    /// The terminal is below 80×20: draw only the "enlarge" line.
    pub too_small: bool,
    /// The activity graph and the now panel.
    pub activity: bool,
    /// The running scripts' latest lines under the netns tiles.
    pub live_lines: bool,
    /// The key hints row.
    pub key_hints: bool,
    /// The netns tiles shrunk to one row of status marks.
    pub compact_tiles: bool,
}

/// Decides which parts of the dashboard fit a `width`×`height` terminal:
/// starting with everything, drops the activity graph, then the live lines,
/// then the key hints, then compacts the tiles, until the layout fits. The
/// skip reasons and the failures strip are never dropped.
/// Pure: the result depends only on the size and the state.
pub fn plan_layout(width: u16, height: u16, state: &DashboardState) -> LayoutPlan {
    let mut plan = LayoutPlan {
        too_small: width < MIN_WIDTH || height < MIN_HEIGHT,
        activity: true,
        live_lines: true,
        key_hints: true,
        compact_tiles: false,
    };
    if plan.too_small {
        return plan;
    }
    // Only the number of scripts is used, which no instant changes.
    let scripts = state.scripts(Instant::now()).len();
    let drops: [fn(&mut LayoutPlan); 4] = [
        |p| p.activity = false,
        |p| p.live_lines = false,
        |p| p.key_hints = false,
        |p| p.compact_tiles = true,
    ];
    for drop in drops {
        if layout_height(&plan, width, state, scripts) <= height {
            break;
        }
        drop(&mut plan);
    }
    plan
}

/// The rows the parts `plan` keeps need at `width`.
fn layout_height(plan: &LayoutPlan, width: u16, state: &DashboardState, scripts: usize) -> u16 {
    let failures = failure_lines(&state.failures(), width).len() as u16;
    TOP_BAR_ROWS
        + GAUGE_ROWS
        + skip_lines(state, width).len() as u16
        + unit_panel_rows(state, width)
        + netns_panel_rows(plan, state, scripts)
        + failures
        + if plan.activity { MIN_BOTTOM_ROWS } else { 0 }
        + u16::from(plan.key_hints)
}

/// The rows of the unit grid panel: one row per `width - 2` braille
/// characters (at least one), plus its borders; none if the unit tier is
/// not selected.
fn unit_panel_rows(state: &DashboardState, width: u16) -> u16 {
    if !state.selected().contains(&Phase::Unit) {
        return 0;
    }
    let chars = state.cells().len().div_ceil(CELLS_PER_CHAR);
    let rows = chars.div_ceil(usize::from(width.saturating_sub(2)).max(1));
    rows.clamp(1, usize::from(u16::MAX - 2)) as u16 + 2
}

/// The rows of the netns panel for `scripts` tiles: the tile rows (one if
/// compact), the live lines if kept and the run is still going (rows are
/// kept for them so the layout does not jump as scripts start and stop),
/// and its borders; none if the netns tier is not selected.
fn netns_panel_rows(plan: &LayoutPlan, state: &DashboardState, scripts: usize) -> u16 {
    if !state.selected().contains(&Phase::Netns) {
        return 0;
    }
    let tiles = if plan.compact_tiles {
        1
    } else {
        scripts.div_ceil(TILES_PER_ROW).max(1)
    };
    let live = if plan.live_lines && state.done().is_none() {
        scripts.min(MAX_LIVE_LINES)
    } else {
        0
    };
    (tiles + live).min(usize::from(u16::MAX - 2)) as u16 + 2
}

/// The parts of the dashboard, in the order they are stacked.
#[derive(Clone, Copy)]
enum Part {
    TopBar,
    Gauges,
    /// The skipped tiers' reasons, in full.
    Skips,
    Unit,
    Netns,
    Failures,
    /// The activity graph and the now panel, side by side.
    Bottom,
    /// Blank rows when the bottom panels are dropped.
    Spacer,
    KeyHints,
}

/// Draws one frame of `state` as it stands at `now`. `tick` counts frames
/// and animates the spinners and the banner's pulse.
pub fn draw(frame: &mut Frame, state: &DashboardState, now: Instant, tick: u64) {
    let area = frame.area();
    // Paint every cell first, so none is left on the terminal's background.
    frame.buffer_mut().set_style(area, Style::new().bg(BG));
    let plan = plan_layout(area.width, area.height, state);
    if plan.too_small {
        draw_too_small(frame, state, now);
        return;
    }
    let scripts = state.scripts(now);
    let skips = skip_lines(state, area.width);
    let failures = failure_lines(&state.failures(), area.width);

    let mut parts = vec![
        (Part::TopBar, Constraint::Length(TOP_BAR_ROWS)),
        (Part::Gauges, Constraint::Length(GAUGE_ROWS)),
    ];
    if !skips.is_empty() {
        parts.push((Part::Skips, Constraint::Length(skips.len() as u16)));
    }
    // A grid grown past its history can still overflow once every optional
    // part is gone; it gives up rows (its newest results are clipped, and a
    // failure stays named in the strip) rather than a required part.
    let overflow =
        layout_height(&plan, area.width, state, scripts.len()).saturating_sub(area.height);
    let unit_rows = unit_panel_rows(state, area.width);
    if unit_rows > 0 {
        let rows = unit_rows.saturating_sub(overflow).max(MIN_UNIT_PANEL_ROWS);
        parts.push((Part::Unit, Constraint::Length(rows)));
    }
    let netns_rows = netns_panel_rows(&plan, state, scripts.len());
    if netns_rows > 0 {
        parts.push((Part::Netns, Constraint::Length(netns_rows)));
    }
    if !failures.is_empty() {
        parts.push((Part::Failures, Constraint::Length(failures.len() as u16)));
    }
    if plan.activity {
        parts.push((Part::Bottom, Constraint::Min(MIN_BOTTOM_ROWS)));
    } else {
        parts.push((Part::Spacer, Constraint::Fill(1)));
    }
    if plan.key_hints {
        parts.push((Part::KeyHints, Constraint::Length(1)));
    }

    let rects = Layout::vertical(parts.iter().map(|(_, constraint)| *constraint)).split(area);
    // The banner goes over the activity graph or blank rows, which hold no
    // result; with neither, the top bar's verdict is all there is room for.
    let mut banner_area = None;
    for ((part, _), rect) in parts.iter().zip(rects.iter()) {
        match part {
            Part::TopBar => draw_top_bar(frame, *rect, state, now, tick),
            Part::Gauges => draw_gauges(frame, *rect, state, now, tick),
            Part::Skips => frame.render_widget(Paragraph::new(skips.clone()), *rect),
            Part::Unit => draw_unit_grid(frame, *rect, state),
            Part::Netns => draw_netns(frame, *rect, &plan, &scripts, tick),
            Part::Failures => frame.render_widget(Paragraph::new(failures.clone()), *rect),
            Part::Bottom => {
                let [activity, now_panel] =
                    Layout::horizontal([Constraint::Fill(1), Constraint::Fill(1)]).areas(*rect);
                draw_activity(frame, activity, state, now);
                banner_area = Some(activity);
                draw_now(frame, now_panel, state, &scripts, now);
            }
            Part::Spacer if rect.height >= BANNER_ROWS => banner_area = Some(*rect),
            Part::Spacer => {}
            Part::KeyHints => draw_key_hints(frame, *rect, state),
        }
    }
    if let Some(banner_area) = banner_area {
        draw_banner(frame, banner_area, state, now, tick);
    }
}

/// Draws the one centred line shown below the minimum size: the clock, the
/// ETA and the failure count.
fn draw_too_small(frame: &mut Frame, state: &DashboardState, now: Instant) {
    let text = format!(
        "enlarge the terminal · ⏱ {} · {} · ✘ {}",
        mmss(state.elapsed(now)),
        eta_text(state, now),
        state.failures().len()
    );
    let area = frame.area();
    let row = area.centered_vertically(Constraint::Length(1));
    let line = Paragraph::new(text)
        .style(Style::new().fg(FG))
        .alignment(Alignment::Center);
    frame.render_widget(line, row);
}

/// Draws the top bar: the ref and commit, then the run's status (its
/// verdict once done), on the left; the failure count, clock and ETA on
/// the right. The ref is shortened so the rest always fits.
fn draw_top_bar(frame: &mut Frame, area: Rect, state: &DashboardState, now: Instant, tick: u64) {
    let failures = state.failures().len();
    let failure_style = if failures > 0 {
        Style::new().fg(RED)
    } else {
        Style::new().fg(GREY)
    };
    let right = Line::from(vec![
        Span::styled(format!(" ✘ {failures}  "), failure_style),
        Span::styled(clock_text(state, now), Style::new().fg(FG)),
    ]);
    let [left_area, right_area] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(right.width() as u16),
    ])
    .areas(area);

    let header = state.header();
    // The verdict takes its run time when that fits beside the shortest
    // identity (the ref cut to `…`); otherwise the clock beside it shows
    // the run time, so the verdict is shortened, never clipped.
    let shortest = format!(" zpr-dev build … · {}  ", header.short_sha);
    let status_room = usize::from(left_area.width).saturating_sub(columns(&shortest));
    let (status, color) = match verdict(state, now, tick) {
        Some((text, color)) => {
            let timed = timed(&text, state, now);
            let fits = columns(&timed) <= status_room;
            (if fits { timed } else { text }, color)
        }
        None => (format!("{} running", spinner(tick)), ACCENT),
    };
    let fixed = format!(" zpr-dev build  · {}  {status}", header.short_sha);
    let room = usize::from(left_area.width).saturating_sub(columns(&fixed));
    let left = Line::from(vec![
        Span::styled(
            format!(
                " zpr-dev build {} · {}  ",
                truncate(&header.reference, room),
                header.short_sha
            ),
            Style::new().fg(FG).add_modifier(Modifier::BOLD),
        ),
        Span::styled(status, Style::new().fg(color)),
    ]);
    frame.render_widget(Paragraph::new(left), left_area);
    frame.render_widget(Paragraph::new(right), right_area);
}

/// Draws one gauge per selected phase, side by side, in equal widths.
fn draw_gauges(frame: &mut Frame, area: Rect, state: &DashboardState, now: Instant, tick: u64) {
    let phases = state.selected();
    let rects = Layout::horizontal(vec![Constraint::Fill(1); phases.len()]).split(area);
    for (phase, rect) in phases.iter().zip(rects.iter()) {
        let view = state.phase(*phase, now);
        let title = Line::from(vec![
            mark(&view, tick),
            Span::raw(format!(" {}", phase_name(*phase))),
        ]);
        let block = panel(title);
        let inner = block.inner(*rect);
        frame.render_widget(block, *rect);
        frame.render_widget(Paragraph::new(gauge_line(&view, inner.width)), inner);
    }
}

/// The inside of a phase gauge `width` wide: a bar filled against the
/// phase's history, then its time; or `skipped` in grey (the reason is
/// below the gauges, in [`skip_lines`]).
fn gauge_line(view: &PhaseView, width: u16) -> Line<'static> {
    let (ratio, time, failed) = match view {
        PhaseView::Skipped(_) => return Line::styled("skipped", Style::new().fg(GREY)),
        PhaseView::Pending => (0.0, "--:--".to_string(), false),
        PhaseView::Running { elapsed, expected } => (
            progress(*elapsed, *expected),
            format!(
                "{}/{}",
                mmss(*elapsed),
                expected.map_or("--:--".to_string(), mmss)
            ),
            false,
        ),
        PhaseView::Passed(took) => (1.0, mmss(*took), false),
        PhaseView::Failed(took) => (1.0, mmss(*took), true),
    };
    let bar_width = usize::from(width).saturating_sub(time.chars().count() + 1);
    let mut spans = if failed {
        bar(bar_width, ratio, |_| RED)
    } else {
        bar(bar_width, ratio, grad)
    };
    spans.push(Span::styled(format!(" {time}"), Style::new().fg(FG)));
    Line::from(spans)
}

/// `<tier> skipped: <reason>` for each skipped tier, wrapped in full to
/// `width`, in grey. A skip does not depend on the instant, so any will do.
fn skip_lines(state: &DashboardState, width: u16) -> Vec<Line<'static>> {
    state
        .selected()
        .iter()
        .filter_map(|phase| match state.phase(*phase, Instant::now()) {
            PhaseView::Skipped(reason) => Some(format!("{} skipped: {reason}", phase_name(*phase))),
            _ => None,
        })
        .flat_map(|text| wrap(&text, usize::from(width)))
        .map(|row| Line::styled(row, Style::new().fg(GREY)))
        .collect()
}

/// Draws the unit grid: eight results per braille character, a character
/// red if any of its results failed, pending if none reported, otherwise
/// its reported dots in the gradient (white for the latest results).
fn draw_unit_grid(frame: &mut Frame, area: Rect, state: &DashboardState) {
    let cells = state.cells();
    let reported = cells.iter().filter(|cell| **cell != Cell::Pending).count();
    let failed = cells.iter().filter(|cell| **cell == Cell::Failed).count();
    let title = Line::from(format!("unit {reported}/{} tests ✘ {failed}", cells.len()));
    let block = panel(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Results at or after this index are drawn white while the run goes on.
    let fresh_from = if state.done().is_some() {
        usize::MAX
    } else {
        cells
            .iter()
            .enumerate()
            .filter(|(_, cell)| **cell != Cell::Pending)
            .map(|(index, _)| index)
            .rev()
            .nth(FRESH_RESULTS - 1)
            .unwrap_or(0)
    };
    // Only the characters the panel can show are built.
    let visible = usize::from(inner.width) * usize::from(inner.height);
    let chars: Vec<Span> = cells
        .chunks(CELLS_PER_CHAR)
        .take(visible)
        .enumerate()
        .map(|(n, chunk)| {
            let position = n as f64 / cells.len().div_ceil(CELLS_PER_CHAR).max(1) as f64;
            grid_char(chunk, n * CELLS_PER_CHAR, fresh_from, position)
        })
        .collect();
    let width = usize::from(inner.width).max(1);
    let lines: Vec<Line> = chars
        .chunks(width)
        .map(|row| Line::from(row.to_vec()))
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

/// One unit-grid character for the results `chunk`, the first of which is
/// result `first`, at relative `position` in the grid.
fn grid_char(chunk: &[Cell], first: usize, fresh_from: usize, position: f64) -> Span<'static> {
    let full = |color| Span::styled(FULL_BRAILLE.to_string(), Style::new().fg(color));
    if chunk.contains(&Cell::Failed) {
        return full(RED);
    }
    let reported: Vec<usize> = (0..chunk.len())
        .filter(|i| chunk[*i] != Cell::Pending)
        .collect();
    if reported.is_empty() {
        return full(PENDING_CELL);
    }
    let bits: u32 = reported.iter().map(|i| DOT_BITS[*i]).sum();
    let fresh = reported.iter().any(|i| first + i >= fresh_from);
    let color = if fresh { WHITE } else { grad(position) };
    let symbol = char::from_u32(BRAILLE_BASE + bits).unwrap_or(FULL_BRAILLE);
    Span::styled(symbol.to_string(), Style::new().fg(color))
}

/// Draws the netns panel: the tiles (or one row of marks when compact),
/// then, if kept, the latest line of each running script.
fn draw_netns(frame: &mut Frame, area: Rect, plan: &LayoutPlan, scripts: &[ScriptView], tick: u64) {
    let failed = scripts
        .iter()
        .filter(|script| matches!(script.state, PhaseView::Failed(_)))
        .count();
    let block = panel(Line::from(format!(
        "netns {} scripts ✘ {failed}",
        scripts.len()
    )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let tile_rows = if plan.compact_tiles {
        1
    } else {
        scripts.len().div_ceil(TILES_PER_ROW).max(1) as u16
    };
    let [tiles, live] =
        Layout::vertical([Constraint::Length(tile_rows), Constraint::Fill(1)]).areas(inner);
    if plan.compact_tiles {
        let marks: Vec<Span> = scripts
            .iter()
            .flat_map(|script| [mark(&script.state, tick), Span::raw(" ")])
            .collect();
        frame.render_widget(Paragraph::new(Line::from(marks)), tiles);
    } else {
        let rows =
            Layout::vertical(vec![Constraint::Length(1); usize::from(tile_rows)]).split(tiles);
        for (row, chunk) in rows.iter().zip(scripts.chunks(TILES_PER_ROW)) {
            let cols = Layout::horizontal([Constraint::Fill(1); TILES_PER_ROW]).split(*row);
            for (col, script) in cols.iter().zip(chunk) {
                frame.render_widget(
                    Paragraph::new(tile(script, tick, usize::from(col.width))),
                    *col,
                );
            }
        }
    }
    if plan.live_lines {
        frame.render_widget(Paragraph::new(live_lines(scripts, MAX_LIVE_LINES)), live);
    }
}

/// One netns tile `width` wide: a pending name, a running bar against the
/// script's last duration, or a passed or failed name with its duration.
fn tile(script: &ScriptView, tick: u64, width: usize) -> Line<'static> {
    // The mark, its space and the ` mm:ss` timer always fit; the name is
    // shortened to the rest, and a running bar takes what is left after it.
    let name_room = width.saturating_sub(2 + TIMER_WIDTH);
    let shown_name = truncate(&script.name, name_room);
    let name = |color| Span::styled(shown_name.clone(), Style::new().fg(color));
    let timer =
        |took: &Duration, color| Span::styled(format!(" {}", mmss(*took)), Style::new().fg(color));
    let mut spans = vec![mark(&script.state, tick), Span::raw(" ")];
    match &script.state {
        PhaseView::Pending | PhaseView::Skipped(_) => spans.push(name(GREY)),
        PhaseView::Running { elapsed, expected } => {
            let ratio = progress(*elapsed, *expected);
            let bar_width = TILE_BAR_WIDTH.min(name_room.saturating_sub(columns(&shown_name) + 1));
            spans.push(name(FG));
            if bar_width > 0 {
                spans.push(Span::raw(" "));
                spans.extend(bar(bar_width, ratio, |_| heat(ratio)));
            }
            spans.push(timer(elapsed, FG));
        }
        PhaseView::Passed(took) => {
            spans.push(name(FG));
            spans.push(timer(took, GREY));
        }
        PhaseView::Failed(took) => {
            spans.push(name(RED));
            spans.push(timer(took, RED));
        }
    }
    Line::from(spans)
}

/// `name │ latest line` for up to `limit` running scripts.
fn live_lines(scripts: &[ScriptView], limit: usize) -> Vec<Line<'static>> {
    scripts
        .iter()
        .filter(|script| matches!(script.state, PhaseView::Running { .. }))
        .take(limit)
        .map(|script| {
            Line::from(vec![
                Span::styled(format!("{:>16} │ ", script.name), Style::new().fg(GREY)),
                Span::styled(
                    script.latest_line.clone().unwrap_or_default(),
                    Style::new().fg(FG),
                ),
            ])
        })
        .collect()
}

/// The failures strip at `width`: `✘ <name>` for each failure, packed into
/// at most three rows, a name wider than a row wrapped over several. The
/// leading failures that fit are named in full and the rest counted as
/// `+N more`; the first failure is always named, even if that takes more
/// rows.
fn failure_lines(failures: &[String], width: u16) -> Vec<Line<'static>> {
    let width = usize::from(width);
    let entries: Vec<String> = failures.iter().map(|name| format!("✘ {name}")).collect();
    // The most leading entries that fit on their own; making room for the
    // `+N more` count can only hide a few more of them.
    let mut rows = Vec::new();
    let mut shown = 0;
    for entry in &entries {
        push_entry(&mut rows, entry, width);
        if rows.len() > MAX_FAILURE_ROWS {
            break;
        }
        shown += 1;
    }
    let mut shown = shown.max(1).min(entries.len());
    loop {
        let mut rows = Vec::new();
        for entry in &entries[..shown] {
            push_entry(&mut rows, entry, width);
        }
        if shown < entries.len() {
            push_entry(
                &mut rows,
                &format!("+{} more", entries.len() - shown),
                width,
            );
        }
        if rows.len() <= MAX_FAILURE_ROWS || shown <= 1 {
            return rows
                .into_iter()
                .map(|row| Line::styled(row, Style::new().fg(RED)))
                .collect();
        }
        shown -= 1;
    }
}

/// Adds `entry` to `rows` (each at most `width` columns): after two spaces
/// on the last row if it fits there, otherwise on new rows, wrapped if
/// wider than a row.
fn push_entry(rows: &mut Vec<String>, entry: &str, width: usize) {
    match rows.last_mut() {
        Some(row) if columns(row) + 2 + columns(entry) <= width => {
            row.push_str("  ");
            row.push_str(entry);
        }
        _ => rows.extend(wrap(entry, width)),
    }
}

/// Draws the activity graph: lines per second, newest on the right, each
/// column a bar sqrt-scaled to the run's busiest second, coloured by height.
fn draw_activity(frame: &mut Frame, area: Rect, state: &DashboardState, now: Instant) {
    let block = panel(Line::from("activity lines/s"));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let columns = activity_columns(state, now, usize::from(inner.width));
    let peak = state.activity().into_iter().max().unwrap_or(0).max(1);
    let rows = usize::from(inner.height);
    // Each column's height in eighths of a row.
    let heights: Vec<usize> = columns
        .iter()
        .map(|count| {
            ((f64::from(*count) / f64::from(peak)).sqrt() * (rows * 8) as f64).round() as usize
        })
        .collect();
    let lines: Vec<Line> = (0..rows)
        .rev()
        .map(|row| {
            let style = Style::new().fg(heat(row as f64 / rows.max(1) as f64));
            let text: String = heights
                .iter()
                .map(|height| match height.saturating_sub(row * 8).min(8) {
                    0 => ' ',
                    eighths => BARS[eighths - 1],
                })
                .collect();
            Line::styled(text, style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Right), inner);
}

/// The last `width` seconds of activity at `now`: the state's history
/// padded with quiet seconds up to the elapsed time, so the graph keeps
/// moving while no line arrives (and stops at `Done`, with the clock).
fn activity_columns(state: &DashboardState, now: Instant, width: usize) -> Vec<u32> {
    let seconds = state.elapsed(now).as_secs() as usize + 1;
    let quiet = seconds.saturating_sub(state.activity_seconds()).min(width);
    let activity = state.activity();
    let keep = activity.len().min(width - quiet);
    let mut columns = activity[activity.len() - keep..].to_vec();
    columns.resize(keep + quiet, 0);
    columns
}

/// Draws the now panel: during the build the crate count and latest line,
/// during netns the running scripts' lines, otherwise the latest line;
/// after the run the last lines of each failed step.
fn draw_now(
    frame: &mut Frame,
    area: Rect,
    state: &DashboardState,
    scripts: &[ScriptView],
    now: Instant,
) {
    let block = panel(Line::from("now"));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let fg = |text: String| Line::styled(text, Style::new().fg(FG));

    let lines = if state.done().is_some() {
        failed_tail_lines(state, usize::from(inner.height))
    } else {
        let running = state
            .selected()
            .iter()
            .rev()
            .find(|phase| matches!(state.phase(**phase, now), PhaseView::Running { .. }));
        let latest = fg(state.now_line().unwrap_or_default());
        match running {
            Some(Phase::Build) => {
                let (seen, expected) = state.crates();
                let expected = expected.map_or("?".to_string(), |n| n.to_string());
                vec![fg(format!("crates {seen}/{expected}")), latest]
            }
            Some(Phase::Netns) => live_lines(scripts, usize::from(inner.height)),
            _ => vec![latest],
        }
    };
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The last lines of each failed step in `rows` rows: a red heading per
/// step first, then as many of each step's last lines as the rows left
/// share out; when not every heading fits, the rest are counted.
fn failed_tail_lines(state: &DashboardState, rows: usize) -> Vec<Line<'static>> {
    let tails = state.failed_tails();
    if tails.is_empty() {
        return vec![Line::styled("no step failed", Style::new().fg(GREY))];
    }
    let heading = |step: &str| Line::styled(format!("✘ {step}"), Style::new().fg(RED));
    if tails.len() > rows {
        // Not even every heading fits: name what does and count the rest.
        let shown = rows.saturating_sub(1);
        let mut lines: Vec<Line> = tails[..shown]
            .iter()
            .map(|(step, _)| heading(step))
            .collect();
        if rows > 0 {
            let more = format!("+{} more", tails.len() - shown);
            lines.push(Line::styled(more, Style::new().fg(RED)));
        }
        return lines;
    }
    // Every heading fits; the rows left are shared out as tail lines.
    let share = (rows - tails.len()) / tails.len();
    tails
        .into_iter()
        .flat_map(|(step, lines)| {
            let skip = lines.len().saturating_sub(share);
            std::iter::once(heading(&step)).chain(
                lines
                    .into_iter()
                    .skip(skip)
                    .map(|line| Line::styled(line, Style::new().fg(FG))),
            )
        })
        .collect()
}

/// Draws the key hints: how to abort during the run, how to leave after.
fn draw_key_hints(frame: &mut Frame, area: Rect, state: &DashboardState) {
    let hint = if state.done().is_some() {
        "press any key to exit"
    } else {
        "ctrl-c abort"
    };
    let line = Paragraph::new(format!(" {hint}")).style(Style::new().fg(GREY));
    frame.render_widget(line, area);
}

/// The run's verdict once it is done, without its run time (see
/// [`timed`]), with its colour: ALL GREEN (pulsing) only when
/// [`DashboardState::all_green`]; FAILED (with the count of named
/// failures, if any) when the run failed; otherwise a pass that names what
/// was skipped or, for a partial selection, what ran, never ALL GREEN.
/// `None` while running. The top bar and the banner both word the verdict
/// through this one function.
fn verdict(state: &DashboardState, now: Instant, tick: u64) -> Option<(String, Color)> {
    let ok = state.done()?;
    let failures = state.failures().len();
    let verdict = if state.all_green() {
        let phase = (tick % PULSE_TICKS) as f64 / PULSE_TICKS as f64;
        // A triangle wave across the gradient and back.
        let pulse = 1.0 - (2.0 * phase - 1.0).abs();
        ("✔ ALL GREEN".to_string(), grad(pulse))
    } else if !ok || failures > 0 {
        let count = if failures > 0 {
            format!("{failures} ")
        } else {
            String::new()
        };
        (format!("✘ {count}FAILED"), RED)
    } else {
        let skipped: Vec<&str> = state
            .selected()
            .iter()
            .filter(|phase| matches!(state.phase(**phase, now), PhaseView::Skipped(_)))
            .map(|phase| phase_name(*phase))
            .collect();
        let text = if !skipped.is_empty() {
            format!("✔ passed, {} skipped", skipped.join(", "))
        } else if state.selected() == [Phase::Build] {
            "✔ build passed, no tests run".to_string()
        } else if !state.every_tier_selected() {
            let ran: Vec<&str> = state.selected().iter().map(|p| phase_name(*p)).collect();
            format!("✔ passed: {}", ran.join(", "))
        } else {
            "✔ passed, not every tier reported".to_string()
        };
        (text, FG)
    };
    Some(verdict)
}

/// A verdict from [`verdict`] with the run's time: `<verdict> in mm:ss`.
fn timed(verdict: &str, state: &DashboardState, now: Instant) -> String {
    format!("{verdict} in {}", mmss(state.elapsed(now)))
}

/// Draws the verdict as a double-bordered banner in the middle of `area`
/// once the run is done.
fn draw_banner(frame: &mut Frame, area: Rect, state: &DashboardState, now: Instant, tick: u64) {
    let Some((text, color)) = verdict(state, now, tick) else {
        return;
    };
    let text = timed(&text, state, now);
    let width = columns(&text) as u16 + 4;
    let rect = area.centered(Constraint::Length(width), Constraint::Length(BANNER_ROWS));
    let block = Block::bordered()
        .border_type(BorderType::Double)
        .border_style(Style::new().fg(color));
    let banner = Paragraph::new(text)
        .block(block)
        .alignment(Alignment::Center)
        .style(Style::new().fg(color).bg(BG).add_modifier(Modifier::BOLD));
    frame.render_widget(Clear, rect);
    frame.render_widget(banner, rect);
}

/// A rounded panel in DIM with `title` in bold ACCENT.
fn panel(title: Line<'static>) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(DIM))
        .title(title.style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)))
}

/// The status mark of a phase or script: `✔` passed, a spinner running,
/// `·` pending or skipped, `✘` failed.
fn mark(view: &PhaseView, tick: u64) -> Span<'static> {
    let (symbol, color) = match view {
        PhaseView::Pending => ('·', DIM),
        PhaseView::Skipped(_) => ('·', GREY),
        PhaseView::Running { .. } => (spinner(tick), ACCENT),
        PhaseView::Passed(_) => ('✔', grad(0.0)),
        PhaseView::Failed(_) => ('✘', RED),
    };
    Span::styled(symbol.to_string(), Style::new().fg(color))
}

/// A bar `width` characters long, `ratio` of it filled with `━` coloured
/// by `color` at each character's relative position, the rest `╌` in DIM.
fn bar(width: usize, ratio: f64, color: impl Fn(f64) -> Color) -> Vec<Span<'static>> {
    let filled = ((ratio.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    let mut spans: Vec<Span> = (0..filled)
        .map(|n| Span::styled("━", Style::new().fg(color(n as f64 / width as f64))))
        .collect();
    spans.push(Span::styled(
        "╌".repeat(width - filled),
        Style::new().fg(DIM),
    ));
    spans
}

/// How far work that has run `elapsed` is through its `expected` duration,
/// capped at 1; 0 without history.
fn progress(elapsed: Duration, expected: Option<Duration>) -> f64 {
    match expected {
        Some(expected) if !expected.is_zero() => {
            (elapsed.as_secs_f64() / expected.as_secs_f64()).min(1.0)
        }
        _ => 0.0,
    }
}

/// The spinner frame for `tick`.
fn spinner(tick: u64) -> char {
    SPINNER[(tick % SPINNER.len() as u64) as usize]
}

/// The name a phase is shown under.
fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Build => "build",
        Phase::Unit => "unit",
        Phase::Proof => "proof",
        Phase::Netns => "netns",
        Phase::Docker => "docker",
    }
}

/// `text` cut to at most `max` terminal columns, ending in `…` when cut.
/// Wide characters (CJK, for example) take two columns each.
fn truncate(text: &str, max: usize) -> String {
    if columns(text) <= max {
        return text.to_string();
    }
    // Keep the longest prefix that leaves one column for the `…`.
    let mut kept = String::new();
    for ch in text.chars() {
        kept.push(ch);
        if columns(&kept) + 1 > max {
            kept.pop();
            break;
        }
    }
    format!("{kept}…")
}

/// `text` wrapped into rows of at most `width` terminal columns. Rows
/// break at spaces; a word wider than a whole row is split between
/// characters, starting on the current row, so no text is ever lost.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut rows = vec![String::new()];
    for (n, word) in text.split(' ').enumerate() {
        let gap = if n == 0 { "" } else { " " };
        let current = columns(rows.last().expect("rows is never empty"));
        let oversized = columns(word) > width;
        if current + gap.len() + columns(word) <= width
            || (oversized && current + gap.len() < width)
        {
            // The word (or, when oversized, its start) goes on this row.
            rows.last_mut().expect("rows is never empty").push_str(gap);
        } else if current > 0 {
            rows.push(String::new());
        }
        for ch in word.chars() {
            let row = rows.last_mut().expect("rows is never empty");
            let mut buf = [0; 4];
            if !row.is_empty() && columns(row) + columns(ch.encode_utf8(&mut buf)) > width {
                rows.push(String::new());
            }
            rows.last_mut().expect("rows is never empty").push(ch);
        }
    }
    rows
}

/// How many terminal columns `text` takes, as ratatui lays it out.
fn columns(text: &str) -> usize {
    Span::raw(text).width()
}

/// `mm:ss` (minutes may exceed 59).
fn mmss(duration: Duration) -> String {
    let secs = duration.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

/// The top bar's clock: `⏱ mm:ss  ETA ~mm:ss` during the run (`ETA --:--`
/// when there is no estimate), only `⏱ mm:ss` once the run is done, when
/// there is nothing left to estimate and the verdict needs the room.
fn clock_text(state: &DashboardState, now: Instant) -> String {
    let elapsed = mmss(state.elapsed(now));
    if state.done().is_some() {
        format!("⏱ {elapsed} ")
    } else {
        format!("⏱ {elapsed}  {} ", eta_text(state, now))
    }
}

/// `ETA ~mm:ss`, or `ETA --:--` when there is no estimate.
fn eta_text(state: &DashboardState, now: Instant) -> String {
    match state.eta(now) {
        Some(eta) => format!("ETA ~{}", mmss(eta)),
        None => "ETA --:--".to_string(),
    }
}

/// The gradient at `x` in 0..=1: green, blue, violet, pink.
fn grad(x: f64) -> Color {
    ramp(&GRAD_STOPS, x)
}

/// The heat colour at `x` in 0..=1: green, yellow, red.
fn heat(x: f64) -> Color {
    ramp(&HEAT_STOPS, x)
}

/// The colour at `x` in 0..=1 along evenly spaced `stops`, interpolated
/// linearly between neighbours.
fn ramp(stops: &[(u8, u8, u8)], x: f64) -> Color {
    let scaled = x.clamp(0.0, 1.0) * (stops.len() - 1) as f64;
    let index = (scaled as usize).min(stops.len() - 2);
    let t = scaled - index as f64;
    let (a, b) = (stops[index], stops[index + 1]);
    let mix = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * t).round() as u8;
    Color::Rgb(mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::Duration;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;

    use crate::build::dashboard::state::Header;
    use crate::build::progress::{Event, Phase, PhaseOutcome};
    use crate::build::timings::Timings;

    /// Every phase, as `--test all` selects them.
    const ALL: [Phase; 5] = [
        Phase::Build,
        Phase::Unit,
        Phase::Proof,
        Phase::Netns,
        Phase::Docker,
    ];

    /// The supported sizes the tests draw at, smallest first.
    const SIZES: [(u16, u16); 5] = [(80, 20), (80, 24), (80, 30), (120, 40), (200, 60)];

    /// How far a fixture run has got.
    #[derive(Clone, Copy)]
    enum Stage {
        /// No event yet.
        Fresh,
        /// Build and unit over, the netns tier running four scripts.
        Mid,
        /// Every phase over and `Done` sent.
        Done,
    }

    /// Seconds as a `Duration`.
    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// A state for `selected` with `history`, under a fixed header.
    fn state(selected: &[Phase], history: Option<Timings>) -> DashboardState {
        let header = Header {
            reference: "origin/main".to_string(),
            short_sha: "522971a6".to_string(),
        };
        DashboardState::new(header, selected.to_vec(), history)
    }

    /// The step id of fixture netns script `n`; script 3 is `zode-join`.
    fn script_id(n: usize) -> String {
        if n == 3 {
            "netns-zode-join-test.sh".to_string()
        } else {
            format!("netns-script{n:02}-test.sh")
        }
    }

    /// A step `step` of `phase` starting.
    fn started(phase: Phase, step: &str) -> Event {
        Event::StepStarted {
            phase,
            step: step.to_string(),
        }
    }

    /// A step `step` finishing.
    fn finished(step: &str, ok: bool) -> Event {
        Event::StepFinished {
            step: step.to_string(),
            ok,
            log: PathBuf::from(format!("/nonexistent/{step}.log")),
        }
    }

    /// A line `text` printed by step `step`.
    fn line(step: &str, text: &str) -> Event {
        Event::Line {
            step: step.to_string(),
            text: text.to_string(),
        }
    }

    /// A full `--test all` run with a previous run's history (3,900 unit
    /// results, 15 netns scripts), at `stage`, and the instant to draw it
    /// at. When `failing`, unit test `alpha::fails` and script `zode-join`
    /// fail.
    fn full_run(stage: Stage, failing: bool) -> (DashboardState, Instant) {
        let history = Timings {
            phases: ALL.iter().map(|phase| (*phase, 100.0)).collect(),
            steps: (0..15)
                .map(|n| (script_id(n), 60.0))
                .collect::<BTreeMap<_, _>>(),
            unit_results: Some(3900),
            crates: Some(400),
        };
        let mut s = state(&ALL, Some(history));
        let t0 = Instant::now();
        let mut apply = |at: u64, event: Event| s.apply(&event, t0 + secs(at));
        if let Stage::Fresh = stage {
            return (s, t0);
        }
        apply(0, Event::PhaseStarted(Phase::Build));
        apply(0, started(Phase::Build, "zl-zpr-build"));
        apply(1, line("zl-zpr-build", "   Compiling zpr v0.1.0"));
        apply(100, finished("zl-zpr-build", true));
        apply(
            100,
            Event::PhaseFinished(Phase::Build, PhaseOutcome::Passed),
        );
        apply(100, Event::PhaseStarted(Phase::Unit));
        apply(100, started(Phase::Unit, "zl-zpr-test"));
        for n in 0..3900u64 {
            let result = if failing && n == 1000 {
                "test alpha::fails ... FAILED".to_string()
            } else {
                format!("test t{n} ... ok")
            };
            apply(100 + n / 20, line("zl-zpr-test", &result));
        }
        apply(300, finished("zl-zpr-test", !failing));
        apply(
            300,
            Event::PhaseFinished(Phase::Unit, PhaseOutcome::of(!failing)),
        );
        apply(300, Event::PhaseStarted(Phase::Proof));
        apply(
            300,
            Event::PhaseFinished(Phase::Proof, PhaseOutcome::Passed),
        );
        apply(300, Event::PhaseStarted(Phase::Netns));
        apply(
            300,
            Event::StepsPlanned {
                phase: Phase::Netns,
                steps: (0..15).map(script_id).collect(),
            },
        );
        for n in 0..4 {
            apply(300, started(Phase::Netns, &script_id(n)));
            apply(330, finished(&script_id(n), !(failing && n == 3)));
        }
        for n in 4..8 {
            apply(330, started(Phase::Netns, &script_id(n)));
            apply(331, line(&script_id(n), &format!("script {n} says hello")));
        }
        if let Stage::Mid = stage {
            return (s, t0 + secs(360));
        }
        for n in 8..15 {
            apply(340, started(Phase::Netns, &script_id(n)));
        }
        for n in 4..15 {
            apply(390, finished(&script_id(n), true));
        }
        apply(
            400,
            Event::PhaseFinished(Phase::Netns, PhaseOutcome::of(!failing)),
        );
        apply(400, Event::PhaseStarted(Phase::Docker));
        apply(
            500,
            Event::PhaseFinished(Phase::Docker, PhaseOutcome::Passed),
        );
        apply(500, Event::Done { ok: !failing });
        (s, t0 + secs(600))
    }

    /// A run of every tier whose netns tier was skipped for lack of user
    /// namespaces, the others passed, done and passed three seconds in.
    fn skipped_run() -> (DashboardState, Instant) {
        let mut s = state(&ALL, None);
        let t0 = Instant::now();
        let events = [
            (0, Event::PhaseStarted(Phase::Build)),
            (1, Event::PhaseFinished(Phase::Build, PhaseOutcome::Passed)),
            (1, Event::PhaseStarted(Phase::Unit)),
            (2, Event::PhaseFinished(Phase::Unit, PhaseOutcome::Passed)),
            (2, Event::PhaseStarted(Phase::Proof)),
            (2, Event::PhaseFinished(Phase::Proof, PhaseOutcome::Passed)),
            (
                2,
                Event::PhaseFinished(Phase::Netns, PhaseOutcome::Skipped("no userns".into())),
            ),
            (2, Event::PhaseStarted(Phase::Docker)),
            (3, Event::PhaseFinished(Phase::Docker, PhaseOutcome::Passed)),
            (3, Event::Done { ok: true }),
        ];
        for (at, event) in &events {
            s.apply(event, t0 + secs(*at));
        }
        (s, t0 + secs(10))
    }

    /// The events of a run of `selected` in which every phase passed, one
    /// second each, done and passed, with their offsets in seconds.
    fn passed_events(selected: &[Phase]) -> Vec<(u64, Event)> {
        let mut events = Vec::new();
        for (n, phase) in selected.iter().enumerate() {
            let n = n as u64;
            events.push((n, Event::PhaseStarted(*phase)));
            events.push((n + 1, Event::PhaseFinished(*phase, PhaseOutcome::Passed)));
        }
        events.push((selected.len() as u64, Event::Done { ok: true }));
        events
    }

    /// A run of `selected` from [`passed_events`], seen ten seconds after
    /// it started.
    fn passed_run(selected: &[Phase]) -> (DashboardState, Instant) {
        let mut s = state(selected, None);
        let t0 = Instant::now();
        for (at, event) in passed_events(selected) {
            s.apply(&event, t0 + secs(at));
        }
        (s, t0 + secs(10))
    }

    /// The text of `buffer`, one line per row.
    fn screen_text(buffer: &Buffer) -> String {
        buffer
            .content()
            .chunks(buffer.area.width as usize)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Draws `state` at `now` on a `width`×`height` test terminal and
    /// returns the screen text.
    fn render(state: &DashboardState, now: Instant, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, state, now, 7)).unwrap();
        screen_text(terminal.backend().buffer())
    }

    /// Every cell is painted the dashboard's background, never left on the
    /// terminal's own: during the run, after it with the banner, and below
    /// the minimum size.
    #[test]
    fn every_cell_has_the_dashboard_background() {
        for (width, height) in [(80, 20), (120, 40), (79, 40)] {
            for stage in [Stage::Mid, Stage::Done] {
                let (s, now) = full_run(stage, true);
                let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
                terminal.draw(|frame| draw(frame, &s, now, 7)).unwrap();
                let buffer = terminal.backend().buffer();
                for cell in buffer.content() {
                    assert_eq!(cell.bg, BG, "{width}x{height}");
                }
            }
        }
    }

    /// No letter or digit is drawn in `DIM`, which is too dark on `BG` to
    /// read: `DIM` is for decoration (borders, bar trails, pending dots)
    /// only, and secondary text uses `GREY`.
    #[test]
    fn no_text_is_drawn_in_dim() {
        for (width, height) in [(80, 24), (200, 60)] {
            for (stage, failing) in [
                (Stage::Mid, true),
                (Stage::Done, true),
                (Stage::Done, false),
            ] {
                let (s, now) = full_run(stage, failing);
                let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
                terminal.draw(|frame| draw(frame, &s, now, 7)).unwrap();
                for cell in terminal.backend().buffer().content() {
                    let is_text = cell.symbol().chars().any(char::is_alphanumeric);
                    assert!(
                        !(is_text && cell.fg == DIM),
                        "{width}x{height}: {:?} drawn in DIM",
                        cell.symbol()
                    );
                }
            }
        }
    }

    /// A large terminal shows every part, tiles in full.
    #[test]
    fn plan_layout_shows_everything_on_a_large_terminal() {
        let (s, _) = full_run(Stage::Mid, false);
        let everything = LayoutPlan {
            too_small: false,
            activity: true,
            live_lines: true,
            key_hints: true,
            compact_tiles: false,
        };
        assert_eq!(plan_layout(200, 60, &s), everything);
    }

    /// Shrinking the terminal drops, in order, the activity graph, the live
    /// lines, the key hints, then compacts the tiles, each at the first
    /// height where the layout no longer fits. Width 80 is used because at
    /// wider sizes the grid is short enough that compact tiles are never
    /// needed above the minimum height.
    #[test]
    fn plan_layout_drops_parts_in_order() {
        let (s, _) = full_run(Stage::Mid, true);
        let first_without = |part: fn(&LayoutPlan) -> bool| {
            (20..=60u16)
                .rev()
                .find(|height| !part(&plan_layout(80, *height, &s)))
        };
        let activity = first_without(|p| p.activity);
        let live_lines = first_without(|p| p.live_lines);
        let key_hints = first_without(|p| p.key_hints);
        let full_tiles = first_without(|p| !p.compact_tiles);
        // Grid 9 rows, netns 5 tile rows + 4 live lines + 2, failures 1:
        // everything needs 31 rows.
        assert_eq!(activity, Some(30));
        assert_eq!(live_lines, Some(25));
        assert_eq!(key_hints, Some(21));
        assert_eq!(full_tiles, Some(20));
        for height in 20..=60 {
            assert!(!plan_layout(80, height, &s).too_small);
        }
    }

    /// Below 80 columns or 20 rows only the "enlarge" line is drawn.
    #[test]
    fn plan_layout_too_small_below_80_by_20() {
        let (s, now) = full_run(Stage::Mid, true);
        assert!(plan_layout(79, 40, &s).too_small);
        assert!(plan_layout(80, 19, &s).too_small);
        assert!(!plan_layout(80, 20, &s).too_small);
        let text = render(&s, now, 79, 40);
        assert!(text.contains("enlarge the terminal"), "{text}");
        assert!(text.contains("⏱ 06:00"), "{text}");
        assert!(text.contains("✘ 3"), "{text}");
    }

    /// Every size, including below the minimum, draws every stage.
    #[test]
    fn draw_never_panics() {
        let sizes = SIZES.iter().chain(&[(40, 10), (1, 1)]);
        for (width, height) in sizes {
            for stage in [Stage::Fresh, Stage::Mid, Stage::Done] {
                for failing in [false, true] {
                    let (s, now) = full_run(stage, failing);
                    render(&s, now, *width, *height);
                }
            }
        }
    }

    /// The parts the plan drops are absent from the screen, and present
    /// one row taller.
    #[test]
    fn draw_follows_the_plan() {
        let (s, now) = full_run(Stage::Mid, true);
        assert!(render(&s, now, 80, 31).contains("activity"));
        assert!(!render(&s, now, 80, 30).contains("activity"));
        assert!(render(&s, now, 80, 26).contains("script 4 says hello"));
        assert!(!render(&s, now, 80, 25).contains("script 4 says hello"));
        assert!(render(&s, now, 80, 22).contains("ctrl-c abort"));
        assert!(!render(&s, now, 80, 21).contains("ctrl-c abort"));
        assert!(render(&s, now, 80, 21).contains("script05"));
        assert!(!render(&s, now, 80, 20).contains("script05"));
    }

    /// A failed test and a failed script are named on screen at every
    /// supported size, during and after the run.
    #[test]
    fn failed_names_are_visible_at_every_supported_size() {
        for stage in [Stage::Mid, Stage::Done] {
            let (s, now) = full_run(stage, true);
            for (width, height) in SIZES {
                let text = render(&s, now, width, height);
                assert!(text.contains("alpha::fails"), "{width}x{height}\n{text}");
                assert!(text.contains("zode-join"), "{width}x{height}\n{text}");
            }
        }
    }

    /// A skipped tier's reason reads `<tier> skipped: <reason>`.
    #[test]
    fn skipped_reason_is_on_screen() {
        let (s, now) = skipped_run();
        for (width, height) in SIZES {
            let text = render(&s, now, width, height);
            assert!(text.contains("skipped: no userns"), "{text}");
        }
    }

    /// The banner says ALL GREEN only for an all-green run; a passing run
    /// with a skipped tier says so; a failed run says FAILED, without a
    /// count when no failure was named (a check after the tiers failed).
    #[test]
    fn banner_says_all_green_only_when_all_green() {
        let (s, now) = full_run(Stage::Done, false);
        let text = render(&s, now, 120, 40);
        assert!(text.contains("ALL GREEN in 08:20"), "{text}");
        assert!(text.contains("press any key to exit"), "{text}");

        let (s, now) = skipped_run();
        let text = render(&s, now, 120, 40);
        assert!(!text.contains("ALL GREEN"), "{text}");
        assert!(text.contains("passed, netns skipped in 00:03"), "{text}");
        let text = render(&s, now, 80, 20);
        let top = text.lines().next().unwrap_or_default();
        assert!(top.contains("✔ passed, netns skipped in 00:03"), "{text}");

        let (s, now) = full_run(Stage::Done, true);
        let text = render(&s, now, 120, 40);
        assert!(text.contains("✘ 3 FAILED in 08:20"), "{text}");
        assert!(!text.contains("ALL GREEN"), "{text}");

        let (s, _) = full_run(Stage::Mid, false);
        assert!(!render(&s, Instant::now(), 120, 40).contains("FAILED"));
        let mut s = state(&[Phase::Build], None);
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        s.apply(
            &Event::PhaseFinished(Phase::Build, PhaseOutcome::Passed),
            t0,
        );
        s.apply(&Event::Done { ok: false }, t0);
        let text = render(&s, t0, 120, 40);
        assert!(text.contains("✘ FAILED in 00:00"), "{text}");
        assert!(!text.contains("0 FAILED"), "{text}");
        assert!(!text.contains("ALL GREEN"), "{text}");
    }

    /// A passing run that did not select every tier names what ran, in
    /// the top bar and the banner; it is never ALL GREEN. At 80 columns,
    /// with a production-length SHA and a ref of double-width characters,
    /// the top bar drops the run time (the clock shows it) rather than
    /// clip the verdict.
    #[test]
    fn partial_selection_names_what_ran() {
        let cases = [
            (&[Phase::Build][..], "✔ build passed, no tests run", "00:01"),
            (
                &[Phase::Build, Phase::Unit][..],
                "✔ passed: build, unit",
                "00:02",
            ),
            (
                &[Phase::Build, Phase::Netns, Phase::Docker][..],
                "✔ passed: build, netns, docker",
                "00:03",
            ),
        ];
        for (selected, verdict, took) in cases {
            let (s, now) = passed_run(selected);
            let timed = format!("{verdict} in {took}");
            for (width, height) in [(80, 20), (120, 40)] {
                let text = render(&s, now, width, height);
                let top = text.lines().next().unwrap_or_default();
                assert!(top.contains(verdict), "{width}x{height}\n{text}");
                assert!(top.contains(&format!("⏱ {took}")), "{text}");
                assert!(!text.contains("ALL GREEN"), "{width}x{height}\n{text}");
            }
            // At 120x40 the top bar has room for the run time, and the
            // banner repeats the verdict below it.
            let text = render(&s, now, 120, 40);
            assert_eq!(text.matches(&timed).count(), 2, "{text}");

            let mut wide = DashboardState::new(
                Header {
                    reference: "功能/仪表板的一个非常长的分支名称".to_string(),
                    short_sha: "0123456789ab".to_string(),
                },
                selected.to_vec(),
                None,
            );
            for event in passed_events(selected) {
                wide.apply(&event.1, now - secs(10) + secs(event.0));
            }
            let text = render(&wide, now, 80, 20);
            let top = text.lines().next().unwrap_or_default();
            assert!(top.contains(verdict), "{text}");
            assert!(top.contains("0123456789ab"), "{text}");
            assert!(top.contains(&format!("⏱ {took}")), "{text}");
        }
    }

    /// After the run the now panel shows the last lines of each failed
    /// step.
    #[test]
    fn now_panel_shows_failed_tails_after_done() {
        let (s, now) = full_run(Stage::Done, true);
        let text = render(&s, now, 200, 60);
        assert!(text.contains("test t3899 ... ok"), "{text}");
    }

    /// Failures pack into rows of the given width, at most three; the rest
    /// are counted.
    #[test]
    fn failure_lines_pack_and_count_the_overflow() {
        let names: Vec<String> = (0..9).map(|n| format!("test{n}")).collect();
        let text = |width| {
            failure_lines(&names, width)
                .iter()
                .map(|line| line.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(text(80).len(), 1);
        assert_eq!(
            text(16),
            ["✘ test0  ✘ test1", "✘ test2  ✘ test3", "✘ test4  +4 more"]
        );
        for width in 16..40 {
            for line in failure_lines(&names, width) {
                assert!(line.width() <= usize::from(width), "{width}: {line}");
                assert!(line.to_string().contains('✘'), "{width}: {line}");
            }
        }
        assert!(failure_lines(&[], 80).is_empty());
    }

    /// A grid grown past its history and three rows of failures still fit
    /// 80×20: the grid gives up rows, not the gauges or the failures.
    #[test]
    fn required_parts_fit_when_the_grid_grows() {
        let (mut s, now) = full_run(Stage::Mid, true);
        for n in 0..1100 {
            let result = if n % 100 == 0 {
                format!("test beta::fails{n} ... FAILED")
            } else {
                format!("test more{n} ... ok")
            };
            s.apply(&line("zl-zpr-test", &result), now);
        }
        let text = render(&s, now, 80, 20);
        assert!(text.contains("✔ build"), "{text}");
        assert!(text.contains("ETA"), "{text}");
        assert!(text.contains("alpha::fails"), "{text}");
        assert!(text.contains(" more"), "{text}");
    }

    /// `text` with every whitespace character removed, so text wrapped
    /// over several rows can be found in a screen.
    fn squeezed(text: &str) -> String {
        text.chars().filter(|ch| !ch.is_whitespace()).collect()
    }

    /// The netns skip reason of a host with neither route: every host
    /// prerequisite missing and no Docker daemon for the fallback.
    fn long_skip_reason() -> String {
        format!(
            "missing: {}, valkey-server, python3; docker fallback unavailable: \
             docker daemon not reachable",
            crate::build::tiers::MISSING_USERNS
        )
    }

    /// A long skip reason is on screen in full, wrapped, at every
    /// supported size, beside a failure and every other gauge.
    #[test]
    fn a_long_skip_reason_is_fully_on_screen() {
        let mut s = state(&ALL, None);
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        s.apply(
            &Event::PhaseFinished(Phase::Build, PhaseOutcome::Passed),
            t0,
        );
        s.apply(&Event::PhaseStarted(Phase::Unit), t0);
        s.apply(&started(Phase::Unit, "zl-zpr-test"), t0);
        for n in 0..3900 {
            let result = if n == 1000 {
                "test alpha::fails ... FAILED".to_string()
            } else {
                format!("test t{n} ... ok")
            };
            s.apply(&line("zl-zpr-test", &result), t0);
        }
        s.apply(&Event::PhaseFinished(Phase::Unit, PhaseOutcome::Failed), t0);
        let reason = long_skip_reason();
        s.apply(
            &Event::PhaseFinished(Phase::Netns, PhaseOutcome::Skipped(reason.clone())),
            t0,
        );
        let wanted = squeezed(&format!("netns skipped: {reason}"));
        for (width, height) in SIZES {
            let text = render(&s, t0, width, height);
            assert!(
                squeezed(&text).contains(&wanted),
                "{width}x{height}\n{text}"
            );
            assert!(text.contains("alpha::fails"), "{width}x{height}\n{text}");
            for name in ["build", "unit", "proof", "netns", "docker"] {
                assert!(text.lines().nth(1).unwrap().contains(name), "{text}");
            }
        }
    }

    /// A failed test whose name is wider than the terminal is on screen in
    /// full, wrapped, at every supported size.
    #[test]
    fn a_long_failure_name_is_fully_on_screen() {
        let name = format!("build::tiers::tests::{}", "x".repeat(69));
        assert_eq!(name.len(), 90);
        let (mut s, now) = full_run(Stage::Mid, true);
        s.apply(
            &line("zl-zpr-test", &format!("test {name} ... FAILED")),
            now,
        );
        for (width, height) in SIZES {
            let text = render(&s, now, width, height);
            assert!(squeezed(&text).contains(&name), "{width}x{height}\n{text}");
        }
    }

    /// A wrapped failure name takes its rows from the strip's three, and
    /// `+N more` counts exactly the failures not named.
    #[test]
    fn wrapped_failure_names_count_in_the_overflow() {
        let long = format!("build::tiers::tests::{}", "x".repeat(69));
        let names: Vec<String> = ["first".to_string(), long.clone()]
            .into_iter()
            .chain((0..20).map(|n| format!("test{n:02}")))
            .collect();
        let rows: Vec<String> = failure_lines(&names, 80)
            .iter()
            .map(|line| line.to_string())
            .collect();
        assert!(rows.len() <= MAX_FAILURE_ROWS, "{rows:?}");
        let text = rows.concat();
        assert!(squeezed(&text).contains(&long), "{rows:?}");
        let named = names
            .iter()
            .filter(|name| text.contains(&format!("✘ {name}")) || **name == long)
            .count();
        let more = format!("+{} more", names.len() - named);
        assert!(text.contains(&more), "{more} in {rows:?}");
        for width in [16, 40, 80] {
            for line in failure_lines(&names, width) {
                assert!(line.width() <= usize::from(width), "{width}: {line}");
            }
        }
        // A name alone wider than three rows is still named in full.
        let huge = vec!["y".repeat(300), "z".to_string()];
        let rows: Vec<String> = failure_lines(&huge, 80)
            .iter()
            .map(|line| line.to_string())
            .collect();
        assert!(squeezed(&rows.concat()).contains(&huge[0]), "{rows:?}");
        assert!(rows.concat().ends_with("+1 more"), "{rows:?}");
    }

    /// Wrapping breaks at spaces, breaks a word only when it is wider than
    /// a row, and measures in terminal columns.
    #[test]
    fn wrap_breaks_at_spaces_and_splits_only_oversized_words() {
        assert_eq!(wrap("aa bb cc", 5), ["aa bb", "cc"]);
        assert_eq!(wrap("aa bbbbbbb", 5), ["aa bb", "bbbbb"]);
        assert_eq!(wrap("✘ abcdef", 4), ["✘ ab", "cdef"]);
        assert_eq!(wrap("界界界", 4), ["界界", "界"]);
        assert_eq!(wrap("", 4), [""]);
    }

    /// Once the run is done no row is kept for live lines, so the now
    /// panel with the failed-step tails gets the room.
    #[test]
    fn no_live_rows_are_kept_after_done() {
        let (s, now) = full_run(Stage::Done, true);
        assert!(plan_layout(80, 28, &s).activity);
        assert!(render(&s, now, 80, 28).contains("test t3899 ... ok"));
    }

    /// The verdict is in the top bar at every size, and the banner never
    /// covers the grid when no blank rows are left for it.
    #[test]
    fn verdict_is_always_shown_and_the_banner_covers_no_results() {
        let (s, now) = full_run(Stage::Done, true);
        for (width, height) in SIZES.iter().chain(&[(80, 21)]) {
            let text = render(&s, now, *width, *height);
            let top = text.lines().next().unwrap_or_default();
            assert!(top.contains("3 FAILED in 08:20"), "{text}");
        }
        assert!(!render(&s, now, 80, 21).contains('╔'));
    }

    /// A long ref is shortened so the status and the clock stay readable.
    #[test]
    fn a_long_ref_is_shortened_in_the_top_bar() {
        let header = Header {
            reference: "origin/feature/a-very-long-branch-name-for-the-dashboard".to_string(),
            short_sha: "522971a6".to_string(),
        };
        let mut s = DashboardState::new(header, vec![Phase::Build], None);
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        let text = render(&s, t0, 80, 20);
        let top = text.lines().next().unwrap_or_default();
        for part in [
            "origin/feature/",
            "…",
            "522971a6",
            "running",
            "⏱ 00:00",
            "ETA --:--",
        ] {
            assert!(top.contains(part), "{part}\n{top}");
        }
    }

    /// A running tile with a long name keeps its timer at 80 columns.
    #[test]
    fn running_tiles_keep_their_timer_at_80_columns() {
        let mut s = state(&[Phase::Build, Phase::Netns], None);
        let t0 = Instant::now();
        let steps: Vec<String> = ["oidc-file-interplay", "a", "b"]
            .iter()
            .map(|name| format!("netns-{name}-test.sh"))
            .collect();
        s.apply(
            &Event::StepsPlanned {
                phase: Phase::Netns,
                steps: steps.clone(),
            },
            t0,
        );
        for step in &steps {
            s.apply(&started(Phase::Netns, step), t0);
        }
        let text = render(&s, t0 + secs(30), 80, 20);
        let row = text
            .lines()
            .find(|row| row.contains("oidc-file-inter"))
            .unwrap_or_default();
        assert_eq!(row.matches("00:30").count(), 3, "{text}");
    }

    /// Failed-step tails give every step a heading before any tail line,
    /// and count the steps whose heading does not fit.
    #[test]
    fn failed_tails_put_headings_first_and_count_the_rest() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        for step in ["a", "b", "c"] {
            s.apply(&started(Phase::Unit, step), t0);
            s.apply(&line(step, &format!("{step} said")), t0);
            s.apply(&finished(step, false), t0);
        }
        let text = |rows| {
            failed_tail_lines(&s, rows)
                .iter()
                .map(|line| line.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(text(3), ["✘ a", "✘ b", "✘ c"]);
        assert_eq!(text(2), ["✘ a", "+2 more"]);
        assert_eq!(text(6), ["✘ a", "a said", "✘ b", "b said", "✘ c", "c said"]);
    }

    /// The activity graph is padded with quiet seconds up to the elapsed
    /// time, so it keeps scrolling while no line arrives, and stops at
    /// `Done`; it shows at most the last `width` seconds.
    #[test]
    fn activity_graph_keeps_moving_while_quiet() {
        let mut s = state(&[Phase::Build], None);
        let t0 = Instant::now();
        s.apply(&started(Phase::Build, "zl-zpr-build"), t0);
        s.apply(&line("zl-zpr-build", "a"), t0);
        s.apply(&line("zl-zpr-build", "b"), t0 + secs(1));
        assert_eq!(activity_columns(&s, t0 + secs(4), 100), [1, 1, 0, 0, 0]);
        assert_eq!(activity_columns(&s, t0 + secs(4), 3), [0, 0, 0]);
        assert_eq!(activity_columns(&s, t0 + secs(2), 2), [1, 0]);
        s.apply(&Event::Done { ok: true }, t0 + secs(2));
        assert_eq!(activity_columns(&s, t0 + secs(9), 100), [1, 1, 0]);
    }
}
