use super::*;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::*,
    System::{ProcessStatus::*, Threading::*},
};
#[derive(Default)]
pub struct Meter {
    prev: Option<(Instant, (u64, u64))>,
    start: Option<Instant>,
    bytes: [u64; 2],
    peak: [f32; 2],
    chart: std::collections::VecDeque<(Instant, [f32; 2])>,
    checkpoint_at: Option<Instant>,
    breakdown_mode: Option<i32>,
    report_at: Option<Instant>,
    cpu: [Option<(u32, Instant, u64)>; 2],
    pid: Option<u32>,
}
#[cfg(target_os="linux")]
fn counter(pid:u32)->Option<(u64,usize)>{
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields:Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let ticks = fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?;
    let pages = fields.get(21)?.parse::<usize>().ok()?;
    let hz=unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    Some((ticks*10_000_000/hz, pages*unsafe{libc::sysconf(libc::_SC_PAGESIZE)} as usize))
}
#[cfg(windows)]
fn counter(pid: u32) -> Option<(u64, usize)> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut mem: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        let mut t = [FILETIME::default(); 4];
        let ok = K32GetProcessMemoryInfo(
            h,
            &mut mem,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ) != 0
            && GetProcessTimes(h, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) != 0;
        CloseHandle(h);
        let total = t[2..]
            .iter()
            .map(|f| ((f.dwHighDateTime as u64) << 32) + f.dwLowDateTime as u64)
            .sum();
        ok.then_some((total, mem.WorkingSetSize))
    }
}
impl Meter {
    pub fn resources(&mut self, u: &App, s: Option<&service::Session>) {
        if self.pid.is_none() {
            self.pid = s.and_then(service::Session::pid)
        }
        let mut labels = Vec::new();
        for (i, (name, id)) in [
            ("KITSUNE", Some(std::process::id())),
            ("Xray", if s.is_some() { self.pid } else { None }),
        ]
        .into_iter()
        .enumerate()
        {
            let Some(pid) = id else { continue };
            if let Some((cpu, ram)) = counter(pid) {
                let now = Instant::now();
                let usage = self.cpu[i]
                    .replace((pid, now, cpu))
                    .filter(|x| x.0 == pid)
                    .map(|(_, at, last)| {
                        // Linux reports 100% per logical CPU, as in top.
                        #[cfg(target_os="linux")]
                        let count=1.0;
                        #[cfg(windows)]
                        let count=std::thread::available_parallelism().map_or(1, usize::from) as f64;
                        format!(
                            "{:.2}%",
                            cpu.saturating_sub(last) as f64
                                / 1e5
                                / (now - at).as_secs_f64().max(0.001)
                                / count
                        )
                    })
                    .unwrap_or("—".into());
                labels.push(format!(
                    "{name}  {:.1} MiB   {usage}",
                    ram as f64 / 1048576.
                ));
            }
        }
        u.set_resources(labels.join("     /     ").into());
    }
    pub fn has_data(&self) -> bool {
        self.start.is_some()
    }
    pub fn sample(&mut self, u: &App, pair: (u64, u64), v: &V) {
        let now = Instant::now();
        let elapsed = now.duration_since(*self.start.get_or_insert(now)).as_secs();
        let Some((last, (rx, tx))) = self.prev.replace((now, pair)) else {
            return;
        };
        let delta = [pair.0.saturating_sub(rx), pair.1.saturating_sub(tx)];
        let rates = delta.map(|n| n as f32 / 125000. / (now - last).as_secs_f32().max(0.01));
        for i in 0..2 {
            self.bytes[i] = self.bytes[i].saturating_add(delta[i]);
            self.peak[i] = self.peak[i].max(rates[i]);
        }
        while self.chart.len() >= 60 || self.chart.front().is_some_and(|(at, _)| now.duration_since(*at).as_secs() >= 60) {
            self.chart.pop_front();
        }
        self.chart.push_back((now, rates));
        u.set_traffic(format!("↓ {:.2}   ↑ {:.2} Mbps", rates[0], rates[1]).into());
        if u.get_paused() || !matches!(u.get_page(), 0 | 4) {
            return;
        }
        u.set_uptime(
            format!(
                "{:02}:{:02}:{:02}",
                elapsed / 3600,
                elapsed / 60 % 60,
                elapsed % 60
            )
            .into(),
        );
        u.set_downloaded(format!("{:.2} MB", self.bytes[0] as f64 / 1e6).into());
        u.set_uploaded(format!("{:.2} MB", self.bytes[1] as f64 / 1e6).into());
        if u.get_page() == 4 || (u.get_page() == 0 && u.get_show_graph()) {
            let bins = minute(&self.chart, now);
            let max = bins.iter().flatten().copied().fold(0.1, f32::max);
            let mut dirty = false;
            for (i, model) in [u.get_chart(), u.get_outgoing()].into_iter().enumerate() {
                if model.row_count() == 60 {
                    for (j, bin) in bins.iter().enumerate() {
                        let value = bin[i] / max;
                        if model.row_data(j) != Some(value) {
                            dirty = true;
                            model.set_row_data(j, value);
                        }
                    }
                } else {
                    dirty = true;
                    let series = ModelRc::new(VecModel::from(bins.iter().map(|b| b[i] / max).collect::<Vec<_>>()));
                    if i == 0 { u.set_chart(series); } else { u.set_outgoing(series); }
                }
            }
            if dirty { redraw(u); }
        }
        if u.get_page() != 4 {
            return;
        }
        let avg = self
            .bytes
            .map(|n| n as f64 / 125000. / elapsed.max(1) as f64);
        u.set_averages(
            format!(
                "{} ↓ {:.2}  ↑ {:.2}    ·    {} ↓ {:.2}  ↑ {:.2} Mbps",
                tr(u, "Средняя", "Average"),
                avg[0],
                avg[1],
                tr(u, "Пик", "Peak"),
                self.peak[0],
                self.peak[1]
            )
            .into(),
        );
        if self.report_at.is_none_or(|at| now.duration_since(at).as_secs() >= 5) {
            self.report(u, v, true);
        }
    }
    pub fn report(&mut self, u: &App, v: &V, active: bool) {
        self.report_at = Some(Instant::now());
        let live = if active { self.bytes[0].saturating_add(self.bytes[1]) } else { 0 };
        let mode = u.get_report_mode();
        render(u, v, live, self.breakdown_mode.replace(mode) != Some(mode));
    }
    pub fn invalidate(&mut self) {
        self.breakdown_mode = None;
    }
    pub fn checkpoint_due(&mut self, gaming:bool) -> bool {
        if self.checkpoint_at.is_some_and(|t| t.elapsed().as_secs() < if gaming {180} else {60}) {
            return false;
        }
        self.checkpoint_at = Some(Instant::now());
        true
    }
    pub fn row(&self, v: &V, id: usize) -> V {
        let bytes = self.bytes[0].saturating_add(self.bytes[1]);
        let seconds = self.start.map_or(0, |t| t.elapsed().as_secs());
        json!({"node":node_key(&v["servers"][id]),"at":chrono::Local::now().timestamp(),"bytes":bytes,"seconds":seconds,"rx":self.bytes[0],"tx":self.bytes[1],"server":editor::title(&v["servers"][id]),"subscription":v["servers"][id]["subscriptionId"]})
    }
}

fn node_key(server: &V) -> Option<&str> {
    server["_statsId"].as_str().or_else(|| server["_kitsuneConfig"].as_str())
}

pub fn last_server(v: &V) -> Option<usize> {
    let key = v["sessions"][0]["node"].as_str()?;
    let mut matches = v["servers"].as_array()?.iter().enumerate()
        .filter(|(_, s)| node_key(s) == Some(key));
    let (id, server) = matches.next()?;
    (matches.next().is_none() && subscriptions::enabled(v, server)).then_some(id)
}

pub fn insert(v: &mut V, row: V) {
    if !v["sessions"].is_array() { v["sessions"] = json!([]); }
    if let Some(rows) = v["sessions"].as_array_mut() {
        rows.insert(0, row);
        rows.truncate(500);
    }
}
// A tray sample covers several seconds. Keep the same time axis when returning
// to the foreground. Only extend a *measured average* back to its previous sample.
fn minute(samples: &std::collections::VecDeque<(Instant, [f32; 2])>, now: Instant) -> [[f32; 2]; 60] {
    let mut bins = [[0.; 2]; 60];
    let mut previous = None;
    for &(at, rate) in samples {
        let age = now.saturating_duration_since(at).as_secs_f32().round() as usize;
        if age >= 60 { continue; }
        let end = 59 - age;
        let start = previous.unwrap_or(end).min(end);
        bins[start..=end].fill(rate);
        previous = Some(end + 1);
    }
    bins
}

fn totals(rows: &[V], now: i64, live: u64) -> [u64; 3] {
    let mut totals = [live; 3];
    for row in rows {
        let Some(at) = row["at"].as_i64() else { continue };
        let age = now.saturating_sub(at);
        for (total, days) in totals.iter_mut().zip([1, 7, 30]) {
            if (0..days * 86400).contains(&age) {
                *total = total.saturating_add(row["bytes"].as_u64().unwrap_or(0));
            }
        }
    }
    totals
}

pub fn report(u: &App, v: &V, live: u64) {
    render(u, v, live, true)
}
fn render(u: &App, v: &V, live: u64, rebuild: bool) {
    use std::fmt::Write;
    let rows = v["sessions"].as_array().map(Vec::as_slice).unwrap_or_default();
    let [day, week, month] = totals(rows, chrono::Local::now().timestamp(), live).map(|n| n as f64 / 1e6);
    u.set_report(format!("{}    {day:.2} MB    /    {week:.2} MB    /    {month:.2} MB",
        tr(u, "24 ч  ·  7 дн  ·  30 дн", "24 h  ·  7 d  ·  30 d")).into());
    if !rebuild { return; }
    let mut text = String::new();
    if u.get_report_mode() == 0 {
        for r in rows {
            if let Some(date) = r["at"].as_i64().and_then(|n| chrono::DateTime::from_timestamp(n, 0)) {
                let elapsed = r["seconds"].as_u64().map(|n| format!("{}:{:02}", n / 60, n % 60)).unwrap_or_else(|| "—".into());
                let mark = if r["interrupted"] == true { tr(u, " · прерван", " · interrupted") } else { "" };
                let _ = writeln!(text, "{}     {}     {:.2} MB     {}{mark}",
                    date.with_timezone(&chrono::Local).format("%d.%m %H:%M"),
                    elapsed, r["bytes"].as_f64().unwrap_or(0.) / 1e6,
                    r["server"].as_str().unwrap_or("—"));
            }
        }
    } else {
        let mut groups = std::collections::BTreeMap::<String, (&str, u64, usize, u64, u64)>::new();
        for row in rows {
            let label = if u.get_report_mode() == 1 {
                row["server"].as_str().unwrap_or("—")
            } else if row["subscription"].is_null() {
                tr(u, "Вручную", "Manual")
            } else {
                v["subscriptions"].as_array().into_iter().flatten()
                    .find(|sub| sub["id"] == row["subscription"])
                    .map_or(tr(u, "Удалённые", "Removed"), subscriptions::title)
            };
            let key = if u.get_report_mode() == 1 {
                row["node"].as_str().map_or_else(|| format!("legacy/{label}"), |id| format!("node/{id}"))
            } else {
                row["subscription"].to_string()
            };
            let entry = groups.entry(key).or_insert((label, 0, 0, 0, 0));
            entry.1 = entry.1.saturating_add(row["bytes"].as_u64().unwrap_or(0));
            entry.2 += 1;
            entry.3 = entry.3.saturating_add(row["rx"].as_u64().unwrap_or(0));
            entry.4 = entry.4.saturating_add(row["tx"].as_u64().unwrap_or(0));
        }
        let mut sorted = groups.into_iter().collect::<Vec<_>>();
        sorted.sort_by_key(|(_, (_, bytes, ..))| std::cmp::Reverse(*bytes));
        for (i, (_, (name, bytes, count, rx, tx))) in sorted.into_iter().enumerate() {
            let _ = writeln!(text, "#{}   {name}   × {count}    {:.2} MB    ↓ {:.2}   ↑ {:.2}", i+1, bytes as f64 / 1e6, rx as f64 / 1e6, tx as f64 / 1e6);
        }
    }
    if text.is_empty() {
        text.push_str(tr(u, "Завершённых сеансов пока нет", "No completed sessions yet"));
    }
    if u.get_breakdown().as_str() != text.as_str() {
        u.set_breakdown(text.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rolling_windows_exclude_future_and_boundary() {
        let now = 40 * 86400;
        let rows = [0, 1, 7, 30, -1].map(|d| json!({"at":now-d*86400,"bytes":10}));
        assert_eq!(totals(&rows, now, 3), [13, 23, 33]);
        assert_eq!(totals(&rows, now, u64::MAX), [u64::MAX; 3]);
    }
    #[test]
    fn hidden_intervals_use_wall_clock() {
        let now = Instant::now();
        let data = [(now - Duration::from_secs(64), [9.;2]), (now - Duration::from_secs(4), [2.;2]), (now, [1.;2])].into();
        let bins = minute(&data, now);
        assert_eq!(bins[54], [0.;2]);
        assert_eq!(bins[55], [2.;2]);
        assert_eq!(bins[56], [1.;2]);
        assert_eq!(bins[59], [1.;2]);
    }
}

#[cfg(test)]
#[test]
fn last_server_never_guesses_from_a_display_name() {
    let mut v = json!({"servers":[{"name":"Demo","_statsId":"a"},{"name":"Demo","_statsId":"b","subscriptionId":7}],
        "sessions":[{"server":"Demo"}]});
    assert_eq!(last_server(&v), None);
    v["sessions"][0]["node"] = "b".into();
    assert_eq!(last_server(&v), Some(1));
    v["subscriptions"] = json!([{"id":7,"disabled":true}]);
    assert_eq!(last_server(&v), None);
    v["servers"][0]["_statsId"] = "b".into();
    assert_eq!(last_server(&v), None);
}

// A single raster for the software renderer. Smooth steps stay within the sampled extrema.
pub fn redraw(u: &App) {
    use slint::{Image, SharedPixelBuffer, Rgba8Pixel};
    const W: usize = 944;
    const H: usize = 112;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(W as u32, H as u32);
    let pixels = buffer.make_mut_slice();
    let light = u.global::<Art>().get_light();
    for (model, color, fill) in [
        (u.get_chart(), if light {[13,132,110]} else {[101,224,193]}, true),
        (u.get_outgoing(), if light {[181,71,29]} else {[255,161,114]}, false)
    ] {
        if model.row_count() < 2 { continue; }
        let samples: Vec<_> = model.iter().collect();
        for x in 0..W {
            let at = x as f32 * (samples.len()-1) as f32 / (W-1) as f32;
            let i = (at as usize).min(samples.len()-2);
            let f = at - i as f32;
            let value = samples[i] + (samples[i+1]-samples[i])*f*f*(3.-2.*f);
            let y = 3. + (1.-value.clamp(0.,1.))*(H-7) as f32;
            for row in (y as usize).saturating_sub(3)..H {
                let edge = (2.1 - (row as f32 - y).abs()).clamp(0.,1.);
                let shade = if fill && row as f32 > y { 0.26*(1.-row as f32/H as f32) } else {0.};
                if edge > 0. || shade > 0. {
                    pixels[row*W+x] = Rgba8Pixel::new(color[0],color[1],color[2],(255.*edge.max(shade)) as u8);
                }
                if !fill && row as f32 > y+3. {break;}
            }
        }
    }
    u.set_plot(Image::from_rgba8(buffer));
}

pub fn clear_plot(u: &App) {
    u.set_chart(ModelRc::default());
    u.set_outgoing(ModelRc::default());
    u.set_plot(slint::Image::default());
}

pub fn end_display(u: &App) {
    clear_plot(u);
    u.set_traffic("—".into());
    u.set_uptime("00:00:00".into());
    u.set_uploaded("0 MB".into());
    u.set_downloaded("0 MB".into());
    u.set_averages(S::default());
}
