// =============================================================================
// Project-Malaria — Native macOS Host Mode Floating Overlay & Mini-Chat
// =============================================================================
// Zoom / Microsoft Teams-style floating control pill + glowing screen-share
// border + expandable floating Mini-Chat drawer, built with pure AppKit + SwiftUI.
//
// Key macOS guarantees:
//   • window.sharingType = .none  → 100% invisible to CGDisplayCreateImage /
//     screencapture so AI vision NEVER sees or gets occluded by the overlay.
//   • NSApplication.activationPolicy = .accessory → zero Dock clutter.
//   • NSPanel(.nonactivatingPanel) → clicking Pause/Stop/Approve never steals
//     window focus from the target app AI is controlling; clicking the Mini-Chat
//     input box smoothly accepts Thai/English typing & IME.
//   • Auto-shows when Computer Use is in Host Mac mode (compact pill when idle,
//     full Zoom/Teams ticker + glowing border when running/approval/takeover),
//     and auto-hides completely in Browser mode.
// =============================================================================

import AppKit
import Foundation
import SwiftUI

// MARK: - Models matching /api/computer-use/overlay/state

struct OverlayMessage: Decodable, Identifiable, Equatable {
    let id: Int64
    let kind: String
    let tool: String?
    let is_error: Bool
    let summary: String
    let created_ms: Int64
}

struct OverlayApproval: Decodable, Identifiable, Equatable {
    let id: Int64
    let tool_name: String
    let reason: String
    let preview: String
}

struct OverlayState: Decodable, Equatable {
    let visible: Bool
    let enabled: Bool
    let mode: String
    let overlay_enabled: Bool
    let overlay_glow: Bool
    let conversation_id: Int64
    let conversation_title: String
    let agent_key: String
    let running: Bool
    let paused: Bool
    let waiting_for_user: Bool
    let takeover_reason: String
    let started_at_ms: Int64
    let status_phase: String // "idle" | "thinking" | "acting" | "waiting_approval" | "paused"
    let status_text: String
    let step_count: Int
    let live_thinking: String
    let live_text: String
    let tool_preparing: String
    let pending_approvals: [OverlayApproval]
    let messages: [OverlayMessage]

    enum CodingKeys: String, CodingKey {
        case visible, enabled, mode, overlay_enabled, overlay_glow
        case conversation_id, conversation_title, agent_key
        case running, paused, waiting_for_user, takeover_reason, started_at_ms
        case status_phase, status_text, step_count
        case live_thinking, live_text, tool_preparing
        case pending_approvals, messages
    }

    init(
        visible: Bool, enabled: Bool, mode: String, overlay_enabled: Bool, overlay_glow: Bool,
        conversation_id: Int64, conversation_title: String, agent_key: String,
        running: Bool, paused: Bool, waiting_for_user: Bool, takeover_reason: String, started_at_ms: Int64,
        status_phase: String, status_text: String, step_count: Int,
        live_thinking: String, live_text: String, tool_preparing: String,
        pending_approvals: [OverlayApproval], messages: [OverlayMessage]
    ) {
        self.visible = visible
        self.enabled = enabled
        self.mode = mode
        self.overlay_enabled = overlay_enabled
        self.overlay_glow = overlay_glow
        self.conversation_id = conversation_id
        self.conversation_title = conversation_title
        self.agent_key = agent_key
        self.running = running
        self.paused = paused
        self.waiting_for_user = waiting_for_user
        self.takeover_reason = takeover_reason
        self.started_at_ms = started_at_ms
        self.status_phase = status_phase
        self.status_text = status_text
        self.step_count = step_count
        self.live_thinking = live_thinking
        self.live_text = live_text
        self.tool_preparing = tool_preparing
        self.pending_approvals = pending_approvals
        self.messages = messages
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        visible = try c.decodeIfPresent(Bool.self, forKey: .visible) ?? false
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "browser"
        overlay_enabled = try c.decodeIfPresent(Bool.self, forKey: .overlay_enabled) ?? true
        overlay_glow = try c.decodeIfPresent(Bool.self, forKey: .overlay_glow) ?? true
        conversation_id = try c.decodeIfPresent(Int64.self, forKey: .conversation_id) ?? 0
        conversation_title = try c.decodeIfPresent(String.self, forKey: .conversation_title) ?? ""
        agent_key = try c.decodeIfPresent(String.self, forKey: .agent_key) ?? "auto"
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        paused = try c.decodeIfPresent(Bool.self, forKey: .paused) ?? false
        waiting_for_user = try c.decodeIfPresent(Bool.self, forKey: .waiting_for_user) ?? false
        takeover_reason = try c.decodeIfPresent(String.self, forKey: .takeover_reason) ?? ""
        started_at_ms = try c.decodeIfPresent(Int64.self, forKey: .started_at_ms) ?? 0
        status_phase = try c.decodeIfPresent(String.self, forKey: .status_phase) ?? "idle"
        status_text = try c.decodeIfPresent(String.self, forKey: .status_text) ?? "Host Mac พร้อมใช้งาน"
        step_count = try c.decodeIfPresent(Int.self, forKey: .step_count) ?? 0
        live_thinking = try c.decodeIfPresent(String.self, forKey: .live_thinking) ?? ""
        live_text = try c.decodeIfPresent(String.self, forKey: .live_text) ?? ""
        tool_preparing = try c.decodeIfPresent(String.self, forKey: .tool_preparing) ?? ""
        pending_approvals = try c.decodeIfPresent([OverlayApproval].self, forKey: .pending_approvals) ?? []
        messages = try c.decodeIfPresent([OverlayMessage].self, forKey: .messages) ?? []
    }

    static let hidden = OverlayState(
        visible: false,
        enabled: false,
        mode: "browser",
        overlay_enabled: true,
        overlay_glow: true,
        conversation_id: 0,
        conversation_title: "",
        agent_key: "auto",
        running: false,
        paused: false,
        waiting_for_user: false,
        takeover_reason: "",
        started_at_ms: 0,
        status_phase: "idle",
        status_text: "Host Mac พร้อมใช้งาน",
        step_count: 0,
        live_thinking: "",
        live_text: "",
        tool_preparing: "",
        pending_approvals: [],
        messages: []
    )
}

// MARK: - Observable Store + Local Bridge Client

@MainActor
final class OverlayStore: ObservableObject {
    @Published var state: OverlayState = .hidden
    @Published var chatExpanded: Bool = false
    @Published var minimized: Bool = false
    @Published var draftMessage: String = ""
    @Published var sending: Bool = false
    @Published var noticeBanner: String? = nil
    @Published var elapsedSeconds: Int = 0

    let controlPlaneURL: String
    let webURL: String
    var onLayoutChange: (() -> Void)?

    private var pollTask: Task<Void, Never>?
    private var tickTimer: Timer?
    private let session: URLSession

    init() {
        self.controlPlaneURL = (ProcessInfo.processInfo.environment["MALARIA_CONTROL_PLANE_URL"] ?? "http://127.0.0.1:8010")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.webURL = ProcessInfo.processInfo.environment["MALARIA_WEB_URL"] ?? "http://127.0.0.1:3000/chat"
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 4.0
        cfg.timeoutIntervalForResource = 6.0
        self.session = URLSession(configuration: cfg)
    }

    func start() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                await self.fetchState()
                let fast = self.state.running || self.chatExpanded || !self.state.pending_approvals.isEmpty
                let sleepNs: UInt64 = fast ? 600_000_000 : (self.state.visible ? 1_400_000_000 : 2_200_000_000)
                try? await Task.sleep(nanoseconds: sleepNs)
            }
        }
        tickTimer?.invalidate()
        tickTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.state.running && self.state.started_at_ms > 0 {
                    let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                    self.elapsedSeconds = max(0, Int((nowMs - self.state.started_at_ms) / 1000))
                } else {
                    self.elapsedSeconds = 0
                }
            }
        }
    }

    func fetchState() async {
        guard let url = URL(string: "\(controlPlaneURL)/api/computer-use/overlay/state") else { return }
        do {
            let (data, resp) = try await session.data(from: url)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                if self.state.visible {
                    self.state = .hidden
                    self.onLayoutChange?()
                }
                return
            }
            let decoded = try JSONDecoder().decode(OverlayState.self, from: data)
            let layoutChanged =
                decoded.visible != self.state.visible ||
                decoded.running != self.state.running ||
                decoded.paused != self.state.paused ||
                decoded.waiting_for_user != self.state.waiting_for_user ||
                decoded.takeover_reason != self.state.takeover_reason ||
                decoded.status_phase != self.state.status_phase ||
                decoded.status_text != self.state.status_text ||
                decoded.step_count != self.state.step_count ||
                decoded.overlay_glow != self.state.overlay_glow ||
                decoded.pending_approvals.count != self.state.pending_approvals.count
            // Auto-expand from minimized if a pending approval or AI takeover request arrives so the user never misses it!
            if (!decoded.pending_approvals.isEmpty || decoded.waiting_for_user) && self.minimized {
                self.minimized = false
            }
            self.state = decoded
            if decoded.running && decoded.started_at_ms > 0 {
                let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                self.elapsedSeconds = max(0, Int((nowMs - decoded.started_at_ms) / 1000))
            } else {
                self.elapsedSeconds = 0
            }
            if layoutChanged {
                self.scheduleLayoutSync()
            }
        } catch {
            // Host bridge temporarily restarting — keep quiet
        }
    }

    func sendControl(action: String, pendingID: Int64? = nil, decision: String? = nil) {
        guard let url = URL(string: "\(controlPlaneURL)/api/computer-use/overlay/control") else { return }
        var body: [String: Any] = [
            "action": action,
            "conversation_id": state.conversation_id,
        ]
        if let pid = pendingID { body["pending_id"] = pid }
        if let dec = decision { body["decision"] = dec }
        Task { [weak self] in
            guard let self else { return }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
            _ = try? await self.session.data(for: req)
            await self.fetchState()
        }
    }

    func sendChatMessage() {
        let trimmed = draftMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !sending else { return }
        guard let url = URL(string: "\(controlPlaneURL)/api/computer-use/overlay/send") else { return }
        sending = true
        noticeBanner = nil
        let msg = trimmed
        draftMessage = ""
        Task { [weak self] in
            guard let self else { return }
            defer { self.sending = false }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let body: [String: Any] = [
                "conversation_id": self.state.conversation_id,
                "message": msg,
            ]
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
            do {
                let (data, resp) = try await self.session.data(for: req)
                if let http = resp as? HTTPURLResponse, http.statusCode >= 400 {
                    self.draftMessage = msg
                    let errObj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])
                    self.flashNotice((errObj?["error"] as? String) ?? "ส่งข้อความไม่สำเร็จ (HTTP \(http.statusCode))")
                    return
                }
                await self.fetchState()
            } catch {
                self.draftMessage = msg
                self.flashNotice("เชื่อมต่อ ARTEX ไม่สำเร็จ")
            }
        }
    }

    func scheduleLayoutSync() {
        onLayoutChange?()
        // Re-measure on the next runloop tick AFTER SwiftUI finishes committing the new View body
        DispatchQueue.main.async { [weak self] in
            self?.onLayoutChange?()
        }
    }

    func toggleChat() {
        chatExpanded.toggle()
        if chatExpanded { minimized = false }
        scheduleLayoutSync()
    }

    func toggleMinimize() {
        minimized.toggle()
        if minimized { chatExpanded = false }
        scheduleLayoutSync()
    }

    func openFullWebUI() {
        var target = webURL
        if state.conversation_id > 0 {
            let sep = target.contains("?") ? "&" : "?"
            target += "\(sep)id=\(state.conversation_id)"
        }
        if let u = URL(string: target) {
            NSWorkspace.shared.open(u)
        }
    }

    func flashNotice(_ text: String) {
        noticeBanner = text
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 3_500_000_000)
            await MainActor.run {
                if self?.noticeBanner == text {
                    self?.noticeBanner = nil
                }
            }
        }
    }

    var formattedElapsed: String {
        let mins = elapsedSeconds / 60
        let secs = elapsedSeconds % 60
        return String(format: "%d:%02d", mins, secs)
    }
}

// MARK: - Frosted Glass NSVisualEffectView Wrapper

struct GlassBackground: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .hudWindow
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow
    var cornerRadius: CGFloat = 16

    func makeNSView(context: Context) -> NSVisualEffectView {
        let v = NSVisualEffectView()
        v.material = material
        v.blendingMode = blendingMode
        v.state = .active
        v.wantsLayer = true
        v.layer?.cornerRadius = cornerRadius
        v.layer?.masksToBounds = true
        return v
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.layer?.cornerRadius = cornerRadius
    }
}

// MARK: - Pulsing Status Indicator

struct PulsingDot: View {
    let color: Color
    let pulsing: Bool
    @State private var animate = false

    var body: some View {
        ZStack {
            if pulsing {
                Circle()
                    .fill(color.opacity(0.45))
                    .frame(width: 14, height: 14)
                    .scaleEffect(animate ? 1.5 : 0.7)
                    .opacity(animate ? 0.0 : 0.85)
                    .animation(.easeOut(duration: 1.25).repeatForever(autoreverses: false), value: animate)
            }
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
        }
        .frame(width: 14, height: 14)
        .onAppear { animate = true }
    }
}

// MARK: - Screen-Share Glow Border View (Zoom / Teams style)

struct GlowBorderView: View {
    @ObservedObject var store: OverlayStore
    @State private var breathe = false

    private var borderColor: Color {
        switch store.state.status_phase {
        case "waiting_approval", "paused":
            return Color(red: 0.96, green: 0.62, blue: 0.04) // Amber
        default:
            return Color(red: 0.06, green: 0.73, blue: 0.51) // Emerald
        }
    }

    var body: some View {
        RoundedRectangle(cornerRadius: 10, style: .continuous)
            .strokeBorder(borderColor.opacity(breathe ? 0.92 : 0.52), lineWidth: 3.5)
            .shadow(color: borderColor.opacity(0.65), radius: 8)
            .padding(1)
            .ignoresSafeArea()
            .onAppear {
                withAnimation(.easeInOut(duration: 1.4).repeatForever(autoreverses: true)) {
                    breathe = true
                }
            }
    }
}

// MARK: - Floating Control Pill & Mini-Chat Overlay View

struct FloatingOverlayRootView: View {
    @ObservedObject var store: OverlayStore
    var onFocusChatInput: () -> Void

    // Strictly 4 approved colors: Emerald Green, Crimson Red, Orange/Amber, and Translucent Neutral Gray (ZERO blue!)
    private let emerald = Color(red: 0.06, green: 0.73, blue: 0.51)
    private let crimson = Color(red: 0.88, green: 0.22, blue: 0.24)
    private let amber = Color(red: 0.96, green: 0.62, blue: 0.04)
    private let orange = Color(red: 0.98, green: 0.45, blue: 0.09)

    private var phaseColor: Color {
        switch store.state.status_phase {
        case "acting", "thinking":
            return emerald
        case "waiting_approval":
            return amber
        case "paused":
            return orange
        default:
            return Color.secondary
        }
    }

    private var isActivePhase: Bool {
        store.state.status_phase != "idle"
    }

    var body: some View {
        VStack(alignment: .center, spacing: 10) {
            if store.minimized {
                minimizedChip
            } else {
                controlPillBar
                if let firstApproval = store.state.pending_approvals.first, !store.chatExpanded {
                    inlineApprovalStrip(firstApproval)
                } else if store.state.paused && (store.state.waiting_for_user || !store.state.takeover_reason.isEmpty) && !store.chatExpanded {
                    takeoverHandoffStrip
                }
                if store.chatExpanded {
                    miniChatDrawer
                }
            }
        }
        .padding(14)
        .fixedSize(horizontal: true, vertical: true)
    }

    // Compact corner chip when user clicks minimize
    private var minimizedChip: some View {
        Button(action: { store.toggleMinimize() }) {
            HStack(spacing: 8) {
                PulsingDot(color: phaseColor, pulsing: isActivePhase)
                Text(isActivePhase ? "Malaria AI" : "Host")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                if store.state.running {
                    Text(store.formattedElapsed)
                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(GlassBackground(cornerRadius: 20))
            .overlay(
                Capsule()
                    .strokeBorder(phaseColor.opacity(isActivePhase ? 0.55 : 0.25), lineWidth: 1)
            )
            .clipShape(Capsule())
            .shadow(color: .black.opacity(0.28), radius: 10, y: 4)
        }
        .buttonStyle(InteractivePillStyle(glowColor: isActivePhase ? phaseColor : .clear, hoverFill: Color.primary.opacity(0.08)))
    }

    // Zoom / Microsoft Teams-style Top Floating Pill Bar
    private var controlPillBar: some View {
        HStack(spacing: 12) {
            // Drag grip + status indicator
            HStack(spacing: 9) {
                PulsingDot(color: phaseColor, pulsing: isActivePhase)

                if isActivePhase {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(store.state.status_phase == "paused"
                                 ? "Takeover"
                                 : store.state.status_phase == "waiting_approval"
                                    ? "รออนุมัติ"
                                    : "Malaria AI")
                                .font(.system(size: 11.5, weight: .bold))
                                .foregroundStyle(phaseColor)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                            if store.state.step_count > 0 && store.state.running {
                                Text("#\(store.state.step_count)")
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .background(Color.primary.opacity(0.10))
                                    .clipShape(Capsule())
                                    .fixedSize(horizontal: true, vertical: false)
                            }
                            if store.state.running {
                                Text(store.formattedElapsed)
                                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .fixedSize(horizontal: true, vertical: false)
                            }
                        }
                        Text(store.state.status_text)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    .frame(minWidth: 120, maxWidth: 250, alignment: .leading)
                } else {
                    // Compact idle pill (spacious & crisp)
                    HStack(spacing: 6) {
                        Text("Host Mac")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        Text("·")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(.secondary.opacity(0.6))
                        Text("พร้อม")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                }
            }

            Divider()
                .frame(height: 22)
                .opacity(0.32)

            // Quick Controls (Zoom/Teams style — Green / Red / Orange / Translucent Gray only)
            HStack(spacing: 6) {
                // Toggle Mini-Chat Drawer
                PillIconButton(
                    icon: store.chatExpanded ? "bubble.left.and.bubble.right.fill" : "bubble.left.and.bubble.right",
                    label: isActivePhase ? nil : "แชท",
                    tint: store.chatExpanded ? emerald : Color.primary.opacity(0.88),
                    activeBg: store.chatExpanded ? emerald.opacity(0.18) : Color.primary.opacity(0.07),
                    borderColor: store.chatExpanded ? emerald.opacity(0.38) : Color.primary.opacity(0.10),
                    glowColor: store.chatExpanded ? emerald : .clear,
                    tooltip: "เปิด/ปิด Overlay Chat"
                ) {
                    store.toggleChat()
                    if store.chatExpanded { onFocusChatInput() }
                }

                // Solid Pause / Resume pill (matching solid Stop pill style — Orange for Pause, Emerald for Resume!)
                if store.state.running || store.state.paused {
                    let isPaused = store.state.paused
                    let solidColor = isPaused ? emerald : orange
                    PillIconButton(
                        icon: isPaused ? "play.fill" : "pause.fill",
                        label: isPaused ? "ทำต่อ" : "Pause",
                        tint: .white,
                        activeBg: solidColor,
                        borderColor: Color.white.opacity(0.16),
                        glowColor: solidColor,
                        isSolid: true,
                        tooltip: isPaused ? "คืนการควบคุมให้ AI" : "พัก AI ชั่วคราว (Pause / Takeover)"
                    ) {
                        store.sendControl(action: isPaused ? "resume" : "pause")
                    }
                }

                // Solid Red Stop pill (when AI is running)
                if store.state.running {
                    Button(action: { store.sendControl(action: "stop") }) {
                        HStack(spacing: 5) {
                            Image(systemName: "stop.fill")
                                .font(.system(size: 10, weight: .bold))
                            Text("หยุด")
                                .font(.system(size: 12, weight: .semibold))
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                        }
                        .foregroundStyle(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(crimson)
                        .overlay(
                            Capsule()
                                .strokeBorder(Color.white.opacity(0.16), lineWidth: 0.8)
                        )
                        .clipShape(Capsule())
                    }
                    .buttonStyle(InteractivePillStyle(glowColor: crimson, hoverFill: Color.white.opacity(0.14)))
                    .fixedSize(horizontal: true, vertical: false)
                    .help("หยุดการทำงานของ AI ทันที")
                }

                // Minimize to small chip
                PillIconButton(
                    icon: "chevron.up",
                    label: nil,
                    tint: .secondary,
                    activeBg: Color.primary.opacity(0.06),
                    borderColor: Color.primary.opacity(0.08),
                    tooltip: "ย่อแถบ Overlay"
                ) {
                    store.toggleMinimize()
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, isActivePhase ? 9 : 8)
        .background(GlassBackground(cornerRadius: 24))
        .overlay(
            Capsule()
                .strokeBorder(
                    isActivePhase ? phaseColor.opacity(0.55) : Color.primary.opacity(0.16),
                    lineWidth: isActivePhase ? 1.25 : 0.9
                )
        )
        .clipShape(Capsule())
        .shadow(color: .black.opacity(0.28), radius: 12, y: 4)
    }

    // Inline Takeover Handoff strip when AI is actively waiting for the user (login, 2FA, CAPTCHA, or manual Pause)
    private var takeoverHandoffStrip: some View {
        HStack(spacing: 12) {
            Image(systemName: "pause.circle.fill")
                .foregroundStyle(orange)
                .font(.system(size: 17))
            VStack(alignment: .leading, spacing: 2) {
                Text("AI รอคุณดำเนินการ (Takeover)")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(orange)
                    .lineLimit(1)
                Text(store.state.takeover_reason.isEmpty
                     ? "คุณสามารถคลิกหรือกรอกข้อมูลบนหน้าจอได้อิสระ เสร็จแล้วกด 'ทำต่อ' เพื่อให้ AI เดินงานต่อทันที"
                     : store.state.takeover_reason)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            }
            Spacer(minLength: 4)
            Button(action: { store.sendControl(action: "resume") }) {
                HStack(spacing: 4) {
                    Image(systemName: "play.fill")
                        .font(.system(size: 10, weight: .bold))
                    Text("ทำต่อ")
                        .font(.system(size: 12, weight: .semibold))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
                .foregroundStyle(.white)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(emerald)
                .clipShape(Capsule())
            }
            .buttonStyle(InteractivePillStyle(glowColor: emerald, hoverFill: Color.white.opacity(0.14)))
            .fixedSize(horizontal: true, vertical: false)
            .help("เสร็จแล้ว — ส่งหน้าจอล่าสุดให้ AI ทำงานต่อทันที")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(width: 430)
        .background(GlassBackground(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(orange.opacity(0.55), lineWidth: 1.2)
        )
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .shadow(color: .black.opacity(0.28), radius: 12, y: 4)
    }

    // Inline approval prompt strip when Mini-Chat is collapsed
    private func inlineApprovalStrip(_ item: OverlayApproval) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(Color(red: 0.96, green: 0.62, blue: 0.04))
                .font(.system(size: 15))
            VStack(alignment: .leading, spacing: 2) {
                Text("ขออนุมัติคำสั่ง \(item.tool_name)")
                    .font(.system(size: 11.5, weight: .semibold))
                Text(item.reason.isEmpty ? item.preview : item.reason)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 4)
            Button("ปฏิเสธ") {
                store.sendControl(action: "decide", pendingID: item.id, decision: "denied")
            }
            .font(.system(size: 11, weight: .medium))
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(crimson.opacity(0.18))
            .foregroundStyle(crimson)
            .clipShape(Capsule())
            .buttonStyle(InteractivePillStyle(glowColor: crimson, hoverFill: crimson.opacity(0.12)))

            Button("อนุมัติ") {
                store.sendControl(action: "decide", pendingID: item.id, decision: "allowed")
            }
            .font(.system(size: 11, weight: .semibold))
            .padding(.horizontal, 11)
            .padding(.vertical, 5)
            .background(emerald)
            .foregroundStyle(.white)
            .clipShape(Capsule())
            .buttonStyle(InteractivePillStyle(glowColor: emerald, hoverFill: Color.white.opacity(0.14)))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(width: 430)
        .background(GlassBackground(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color(red: 0.96, green: 0.62, blue: 0.04).opacity(0.55), lineWidth: 1.2)
        )
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .shadow(color: .black.opacity(0.28), radius: 12, y: 4)
    }

    // Expandable Floating Mini-Chat Drawer
    private var miniChatDrawer: some View {
        VStack(spacing: 0) {
            // Drawer Header
            HStack(spacing: 8) {
                Image(systemName: "desktopcomputer")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(isActivePhase ? phaseColor : .secondary)
                Text(store.state.conversation_id > 0
                     ? "Chat #\(store.state.conversation_id) · \(store.state.conversation_title.isEmpty ? store.state.agent_key : store.state.conversation_title)"
                     : "Malaria Overlay Chat")
                    .font(.system(size: 12, weight: .semibold))
                    .lineLimit(1)
                    .truncationMode(.tail)
                Spacer()
                Button(action: { store.openFullWebUI() }) {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.up.right.square")
                            .font(.system(size: 10.5))
                        Text("เปิดเว็บเต็ม")
                            .font(.system(size: 10.5, weight: .medium))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.primary.opacity(0.07))
                    .clipShape(Capsule())
                }
                .buttonStyle(InteractivePillStyle(hoverFill: Color.primary.opacity(0.10)))
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)

            Divider().opacity(0.25)

            // Live Transcript ScrollView
            ScrollViewReader { proxy in
                ScrollView(.vertical, showsIndicators: true) {
                    LazyVStack(alignment: .leading, spacing: 7) {
                        if store.state.messages.isEmpty && !store.state.running {
                            VStack(spacing: 6) {
                                Image(systemName: "sparkles")
                                    .font(.system(size: 20))
                                    .foregroundStyle(.secondary)
                                Text("พิมพ์คำสั่งให้ Malaria AI คุมหน้าจอ Mac ได้จากตรงนี้เลย")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 36)
                        }

                        ForEach(store.state.messages) { msg in
                            messageRow(msg).id(msg.id)
                        }

                        // Inline Approval Cards inside chat
                        ForEach(store.state.pending_approvals) { ap in
                            approvalCardInChat(ap)
                        }

                        // Inline Takeover Handoff Card inside chat when waiting for user
                        if store.state.paused && (store.state.waiting_for_user || !store.state.takeover_reason.isEmpty) {
                            takeoverCardInChat
                        }

                        // Live streaming preview
                        if store.state.running {
                            liveStreamingRow.id("live-stream")
                        }
                    }
                    .padding(11)
                }
                .frame(height: 310)
                .onChange(of: store.state.messages.last?.id) { _, lastID in
                    if let lastID {
                        withAnimation(.easeOut(duration: 0.2)) {
                            proxy.scrollTo(lastID, anchor: .bottom)
                        }
                    }
                }
                .onChange(of: store.state.live_text) { _, _ in
                    if store.state.running {
                        proxy.scrollTo("live-stream", anchor: .bottom)
                    }
                }
            }

            if let notice = store.noticeBanner {
                Text(notice)
                    .font(.system(size: 11))
                    .foregroundStyle(.orange)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.12))
            }

            Divider().opacity(0.25)

            // Mini-Chat Input Bar
            HStack(spacing: 7) {
                TextField(
                    store.state.paused && store.state.waiting_for_user
                        ? "กรอกเสร็จแล้ว พิมพ์บอก AI เพื่อทำต่อได้เลย…"
                        : "พิมพ์สั่ง AI ต่อได้เลย (เช่น \"กดข้ามโฆษณา\")…",
                    text: $store.draftMessage
                )
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(Color.primary.opacity(0.08))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.8)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .onSubmit { store.sendChatMessage() }
                    .onTapGesture { onFocusChatInput() }

                Button(action: { store.sendChatMessage() }) {
                    Group {
                        if store.sending {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.up")
                                .font(.system(size: 12, weight: .bold))
                        }
                    }
                    .foregroundStyle(.white)
                    .frame(width: 28, height: 28)
                    .background(
                        store.draftMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.sending
                            ? Color.secondary.opacity(0.32)
                            : emerald
                    )
                    .clipShape(Circle())
                }
                .buttonStyle(InteractivePillStyle(glowColor: emerald, hoverFill: Color.white.opacity(0.14)))
                .disabled(store.draftMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.sending)
            }
            .padding(10)
        }
        .frame(width: 430)
        .background(GlassBackground(cornerRadius: 16))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.15), lineWidth: 0.9)
        )
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .shadow(color: .black.opacity(0.35), radius: 18, y: 8)
    }

    @ViewBuilder
    private func messageRow(_ msg: OverlayMessage) -> some View {
        switch msg.kind {
        case "user":
            HStack {
                Spacer(minLength: 44)
                Text(msg.summary)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(Color.primary.opacity(0.14))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.18), lineWidth: 0.8)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .textSelection(.enabled)
            }
        case "tool_use":
            HStack(spacing: 6) {
                Image(systemName: msg.tool == "computer_use" ? "cursorarrow.click.2" : "wrench.and.screwdriver")
                    .font(.system(size: 10))
                    .foregroundStyle(Color(red: 0.06, green: 0.73, blue: 0.51))
                Text(msg.summary)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Color.primary.opacity(0.06))
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        case "thinking":
            HStack(spacing: 5) {
                Image(systemName: "brain")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                Text(msg.summary)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .italic()
                    .lineLimit(2)
            }
            .padding(.horizontal, 4)
        default:
            // Assistant reply or error
            HStack {
                Text(msg.summary)
                    .font(.system(size: 12))
                    .foregroundStyle(msg.is_error ? Color.red : .primary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(msg.is_error ? Color.red.opacity(0.12) : Color.primary.opacity(0.07))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .textSelection(.enabled)
                Spacer(minLength: 24)
            }
        }
    }

    private func approvalCardInChat(_ ap: OverlayApproval) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 5) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(Color(red: 0.96, green: 0.62, blue: 0.04))
                Text("รออนุมัติ: \(ap.tool_name)")
                    .font(.system(size: 11.5, weight: .semibold))
            }
            if !ap.reason.isEmpty {
                Text(ap.reason).font(.system(size: 11)).foregroundStyle(.secondary)
            }
            if !ap.preview.isEmpty {
                Text(ap.preview)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            HStack(spacing: 8) {
                Button("ปฏิเสธ") {
                    store.sendControl(action: "decide", pendingID: ap.id, decision: "denied")
                }
                .font(.system(size: 11, weight: .medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(crimson.opacity(0.16))
                .foregroundStyle(crimson)
                .clipShape(Capsule())
                .buttonStyle(InteractivePillStyle(glowColor: crimson, hoverFill: crimson.opacity(0.12)))

                Button("อนุมัติให้รัน") {
                    store.sendControl(action: "decide", pendingID: ap.id, decision: "allowed")
                }
                .font(.system(size: 11, weight: .semibold))
                .padding(.horizontal, 12)
                .padding(.vertical, 5)
                .background(emerald)
                .foregroundStyle(.white)
                .clipShape(Capsule())
                .buttonStyle(InteractivePillStyle(glowColor: emerald, hoverFill: Color.white.opacity(0.14)))
            }
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(red: 0.96, green: 0.62, blue: 0.04).opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color(red: 0.96, green: 0.62, blue: 0.04).opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var takeoverCardInChat: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Image(systemName: "pause.circle.fill")
                    .foregroundStyle(orange)
                Text("AI กำลังรอคุณดำเนินการ (Takeover)")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(orange)
            }
            Text(store.state.takeover_reason.isEmpty
                 ? "คุณสามารถคลิกหรือกรอกข้อมูลบนหน้าจอได้อิสระ เสร็จแล้วกด 'ทำต่อ' หรือพิมพ์ข้อความด้านล่างเพื่อส่งหน้าจอล่าสุดให้ AI เดินงานต่อทันที"
                 : store.state.takeover_reason)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
            HStack(spacing: 8) {
                Button(action: { store.sendControl(action: "resume") }) {
                    HStack(spacing: 4) {
                        Image(systemName: "play.fill").font(.system(size: 10, weight: .bold))
                        Text("เสร็จแล้ว · ให้ AI ทำต่อ").font(.system(size: 11.5, weight: .semibold))
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(emerald)
                    .clipShape(Capsule())
                }
                .buttonStyle(InteractivePillStyle(glowColor: emerald, hoverFill: Color.white.opacity(0.14)))

                if store.state.running {
                    Button("หยุดงาน") {
                        store.sendControl(action: "stop")
                    }
                    .font(.system(size: 11, weight: .medium))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(crimson.opacity(0.16))
                    .foregroundStyle(crimson)
                    .clipShape(Capsule())
                    .buttonStyle(InteractivePillStyle(glowColor: crimson, hoverFill: crimson.opacity(0.12)))
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(orange.opacity(0.12))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(orange.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var liveStreamingRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                ProgressView().controlSize(.mini)
                Text(store.state.status_text)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(phaseColor)
            }
            if !store.state.live_text.isEmpty {
                Text(store.state.live_text)
                    .font(.system(size: 12))
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.primary.opacity(0.06))
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            } else if !store.state.live_thinking.isEmpty {
                Text(store.state.live_thinking)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .italic()
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 2)
    }
}

struct InteractivePillStyle: ButtonStyle {
    var glowColor: Color = .clear
    var hoverFill: Color = Color.primary.opacity(0.10)
    var cornerRadius: CGFloat = 999

    func makeBody(configuration: Configuration) -> some View {
        InteractivePillBody(
            configuration: configuration,
            glowColor: glowColor,
            hoverFill: hoverFill,
            cornerRadius: cornerRadius
        )
    }
}

private struct InteractivePillBody: View {
    let configuration: ButtonStyleConfiguration
    let glowColor: Color
    let hoverFill: Color
    let cornerRadius: CGFloat
    @State private var hovered = false

    var body: some View {
        configuration.label
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(hovered ? hoverFill : Color.clear)
                    .allowsHitTesting(false)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        hovered
                            ? (glowColor == .clear ? Color.primary.opacity(0.28) : Color.white.opacity(0.38))
                            : Color.clear,
                        lineWidth: 1.0
                    )
                    .allowsHitTesting(false)
            )
            .brightness(hovered ? (configuration.isPressed ? -0.05 : 0.06) : 0.0)
            .scaleEffect(configuration.isPressed ? 0.94 : (hovered ? 1.05 : 1.0))
            .shadow(
                color: hovered && glowColor != .clear ? glowColor.opacity(0.45) : Color.clear,
                radius: hovered ? 7 : 0,
                y: hovered ? 1.5 : 0
            )
            .animation(.easeOut(duration: 0.14), value: hovered)
            .animation(.easeOut(duration: 0.10), value: configuration.isPressed)
            .onHover { inside in
                hovered = inside
                if inside {
                    NSCursor.pointingHand.set()
                } else {
                    NSCursor.arrow.set()
                }
            }
            .onDisappear {
                if hovered {
                    hovered = false
                    NSCursor.arrow.set()
                }
            }
    }
}

struct PillIconButton: View {
    let icon: String
    let label: String?
    let tint: Color
    let activeBg: Color
    let borderColor: Color
    var glowColor: Color = .clear
    var isSolid: Bool = false
    let tooltip: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.system(size: isSolid ? 11 : 12, weight: isSolid ? .bold : .semibold))
                if let label {
                    Text(label)
                        .font(.system(size: 12, weight: isSolid ? .semibold : .medium))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
            }
            .foregroundStyle(tint)
            .padding(.horizontal, label != nil ? (isSolid ? 12 : 11) : 9)
            .padding(.vertical, 6)
            .background(activeBg)
            .overlay(
                Capsule()
                    .strokeBorder(borderColor, lineWidth: 0.8)
            )
            .clipShape(Capsule())
        }
        .buttonStyle(
            InteractivePillStyle(
                glowColor: glowColor,
                hoverFill: isSolid ? Color.white.opacity(0.14) : Color.primary.opacity(0.10)
            )
        )
        .fixedSize(horizontal: true, vertical: false)
        .help(tooltip)
    }
}

// MARK: - Non-Activating NSPanel & Glow Border NSWindow

final class OverlayPanel: NSPanel {
    var allowKeyFocus: Bool = false
    override var canBecomeKey: Bool { allowKeyFocus }
    override var canBecomeMain: Bool { false }
}

final class GlowBorderWindow: NSWindow {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

// MARK: - AppDelegate Managing Windows & Layout

@MainActor
final class OverlayAppDelegate: NSObject, NSApplicationDelegate {
    private let store = OverlayStore()
    private var panel: OverlayPanel!
    private var hosting: NSHostingView<FloatingOverlayRootView>!
    private var glowWindow: GlowBorderWindow!
    private var hasPositionedOnce = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        setupGlowWindow()
        setupOverlayPanel()

        store.onLayoutChange = { [weak self] in
            self?.syncWindowVisibilityAndSize()
        }
        store.start()
        syncWindowVisibilityAndSize()
    }

    private func setupGlowWindow() {
        let frame = NSScreen.main?.frame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        glowWindow = GlowBorderWindow(
            contentRect: frame,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        glowWindow.isOpaque = false
        glowWindow.backgroundColor = .clear
        glowWindow.hasShadow = false
        glowWindow.ignoresMouseEvents = true
        glowWindow.level = .statusBar
        // Invisible to CGDisplayCreateImage / screencapture so AI vision never sees the border!
        glowWindow.sharingType = .none
        glowWindow.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        glowWindow.contentView = NSHostingView(rootView: GlowBorderView(store: store))
        glowWindow.orderOut(nil)
    }

    private func setupOverlayPanel() {
        panel = OverlayPanel(
            contentRect: NSRect(x: 400, y: 760, width: 420, height: 60),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = false
        panel.level = .floating
        panel.isMovableByWindowBackground = true
        // Invisible to CGDisplayCreateImage / screencapture so AI never sees or gets occluded by overlay!
        panel.sharingType = .none
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]

        let root = FloatingOverlayRootView(store: store) { [weak self] in
            self?.activateForTyping()
        }
        hosting = NSHostingView(rootView: root)
        if #available(macOS 13.0, *) {
            hosting.sizingOptions = [.intrinsicContentSize]
        }
        panel.contentView = hosting
        panel.orderOut(nil)
    }

    private func activateForTyping() {
        panel.allowKeyFocus = true
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }

    private func syncWindowVisibilityAndSize() {
        // 1. Visibility gate (auto-shows in Host mode, auto-hides in Browser mode or when OFF)
        guard store.state.visible else {
            panel.orderOut(nil)
            glowWindow.orderOut(nil)
            return
        }

        // 2. Glow border (shown while AI is actively running, paused, or waiting approval)
        let shouldGlow = store.state.overlay_glow && store.state.status_phase != "idle"
        if shouldGlow {
            if let screenFrame = NSScreen.main?.frame {
                glowWindow.setFrame(screenFrame, display: true)
            }
            glowWindow.orderFrontRegardless()
        } else {
            glowWindow.orderOut(nil)
        }

        // 3. Resize floating panel cleanly keeping the top edge anchored in place
        panel.allowKeyFocus = store.chatExpanded
        hosting.invalidateIntrinsicContentSize()
        hosting.layoutSubtreeIfNeeded()
        let intrinsic = hosting.intrinsicContentSize
        let fit = hosting.fittingSize
        let rawW = (intrinsic.width > 0 && intrinsic.width < 2000) ? max(intrinsic.width, fit.width) : fit.width
        let rawH = (intrinsic.height > 0 && intrinsic.height < 2000) ? max(intrinsic.height, fit.height) : fit.height
        let newW = max(130, ceil(rawW))
        let newH = max(52, ceil(rawH))

        let screen = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        var targetFrame: NSRect
        if !hasPositionedOnce {
            hasPositionedOnce = true
            let x = screen.midX - newW / 2
            let y = screen.maxY - newH - 6
            targetFrame = NSRect(x: x, y: y, width: newW, height: newH)
        } else if store.minimized {
            // Tuck minimized chip cleanly in the top-right corner
            let x = screen.maxX - newW - 10
            let y = screen.maxY - newH - 6
            targetFrame = NSRect(x: x, y: y, width: newW, height: newH)
        } else {
            let old = panel.frame
            let topY = old.maxY
            let centerX = old.midX
            let clampedX = min(max(screen.minX + 6, centerX - newW / 2), screen.maxX - newW - 6)
            let clampedY = max(screen.minY + 6, min(screen.maxY - newH - 2, topY - newH))
            targetFrame = NSRect(x: clampedX, y: clampedY, width: newW, height: newH)
        }

        panel.setFrame(targetFrame, display: true, animate: false)
        if store.chatExpanded {
            panel.orderFront(nil)
        } else {
            panel.orderFrontRegardless()
        }
    }
}

// MARK: - Entry Point

MainActor.assumeIsolated {
    let app = NSApplication.shared
    let delegate = OverlayAppDelegate()
    app.delegate = delegate
    app.run()
}
