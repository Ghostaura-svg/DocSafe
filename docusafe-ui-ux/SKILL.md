---
name: docusafe-ui-ux
description: Design or refine responsive web apps in the DocuSafe visual style. Use for light workspaces, floating pill navigation, themed gradients, dimensional illustrations, sliding authentication, animated status feedback and interactive process views. Apply to the interface only unless the user requests functional changes.
---

# DocuSafe UI and UX design skill

## Reuse instructions

Apply this guide to the product described by the user. Keep its identity, terminology, content, permissions, routes, data and working behavior. Choose the relevant patterns. A booking app might use Explore, Bookings and History in the pill, a ticket in the hero and a confirmed reservation in the list. Never add vault terminology or an upload workflow just to match the reference.

When given this file alone, ask what product or screen to design. When a brief is present, proceed with it. First identify the main task, its success state, and the actions that are difficult to undo. Map these to the patterns below. Deliver a working, responsive interface when implementation is requested. Use the existing framework and prefer native HTML, CSS, SVG and JavaScript for the interactions.

**Design direction.** Start with a bright, calm work surface, crisp dark type, a compact dramatic header and one vivid accent. Use depth to signal interaction. Reserve spectacle for the welcome illustration and instructional animation. Keep task screens stable and easy to scan. Prefer a few clearly related groups over a grid of equally prominent cards.

## 01 · Semantic colour system

Use three base neutrals in the default theme. White dominates, light grey groups related items, and near-black carries text and selected controls. Apply blue selectively to primary actions, focus, selected edges and a few important words. Keep broad workspace surfaces solid. Avoid metallic finishes, glossy silver panels, excessive glass blur and multicolour gradients.

| Palette | Primary ink | Highlight | Page |
| --- | --- | --- | --- |
| Default | #07090D | #205DE2 | #FFFFFF |
| Forest | #0B1F17 | #16A34A | #F1FAF6 |
| Ocean | #0A1F3D | #2563EB | #F5F8FF |
| Mint | #07332E | #0D9488 | #EFFCF8 |
| Amber | #0F172A | #F59E0B | #FFF9E6 |

Use shared role variables throughout. Derive glow by mixing 60% highlight with white, tint with 11% highlight and white, and night with 82% primary and black. For alternate themes, mix 16% primary with transparency for fine borders. For the standard action gradient use deep navy into blue at 115 degrees. For coloured themes use a darker blend of highlight and primary. Amber buttons use dark text on #FFCA55 to #F59E0B. Use #874305 to #AA5200 when a darker amber band needs white type.

**Theme picker.** Give each choice a name, three swatches, a focus ring and an explicit selected mark. Preview immediately, remember the choice locally and restore it before first paint. Update accents in artwork, avatar, inputs, active pill edge, tables, progress, diagrams and modals. Keep success green and destructive actions red with text or icons so meaning survives theme changes.

## 02 · Typography and information hierarchy

Use Manrope Variable for body copy, controls and labels. Use Space Grotesk Variable for distinctive display text and large values. Supply a system sans-serif fallback. Use tabular numerals for changing counts and times, monospace for aligned technical values. Keep headings short, confident and specific to the task. Start instructions with an action. Label buttons with the result, such as “Save changes”.

Suggested scale for a new app, adjustable to its content: 16–18 px body, 14–16 px controls, 13–14 px secondary labels, 28–44 px page titles and 40–72 px hero text. Use fluid sizing, 1.1–1.2 heading line height and 1.45–1.65 for body copy. Use bold weights selectively. Keep supporting copy to one or two lines near an action. Put optional explanations in expandable details.

## 03 · Spacing, outlines and elevation

Use an 8 px rhythm with 4 px adjustments. Start with 16–24 px mobile gutters, 24–40 px desktop gutters, and a centred content width appropriate to the task. Align headings, controls and data to shared edges. Use 12–20 px radii on surfaces, smaller radii on nested controls and full rounding on pills. Keep one dominant task per view.

Give compact summaries a fine visible outline, restrained shadow, small icon, prominent value and quiet label. Centre related values as a group. Keep summaries smaller than the action they support. Use flat sections for ordinary text. A floating control can use a tighter contact shadow and a second broad shadow, for example 0 2px 5px rgba(0,0,0,.07) and 0 12px 30px rgba(0,0,0,.10). Increase elevation slightly on hover and return smoothly.

## 04 · Iconography and control states

Use consistent outline icons with rounded joins, roughly 18–22 px, and a shared stroke width. Pair unfamiliar icons with text. Give icon-only buttons accessible names and tooltips. Reserve solid marks for emphasis, selected states or brand artwork. Keep circular controls visually balanced with the surrounding text.

Design default, hover, focus-visible, pressed, busy, disabled, success and error states. Hover can lift a control 1–2 px and move a directional arrow slightly forward. Press returns it to the surface with a small scale change. Keep a busy button’s width stable, show a verb such as “Saving…” and prevent duplicate submissions. Restore the action after a recoverable error.

## 05 · Integrated hero and compact application header

**Merged hero.** Treat the public header and welcome artwork as a continuous background. Use deep ink, a restrained accent halo, curved light trails and a few tiny highlights. Keep the text area quiet and readable. Use the product’s main action and a clear sign-in entry. Omit generic marketing section links unless the brief needs them.

**Signed-in header.** Reduce height once the user reaches the workspace. Use a dark-to-light diagonal gradient with subtle cut bands. Start near night at 5%, primary at 39%, glow near 71% and paper near 87%. Choose readable controls against each end. Use a light accent avatar for profile access and a dark rounded sign-out control. Keep the account actions distinct from section navigation.

**Particle chain.** Draw sparse pinpoints joined by thin, low-opacity segments. Drift the chain gently, vary individual sparkle phases and clip it inside the header. Keep bright points away from text. Mark the decoration as hidden from assistive technology and disable pointer events.

## 06 · Floating segmented pill navigation

Use a compact horizontal capsule for the main sections instead of a permanent sidebar. Separate it visually from the brand header. Keep the primary workspace first, specialist tools next, then saved items and history where applicable. Keep profile and sign-out in the account controls. Use real destination names. Avoid forcing four destinations onto every app.

Place one dark rounded indicator beneath the selected label and icon. Add a thin highlight along its lower edge in every palette, including blue in Default. Let the indicator glide to the next item, adapting to label width. Animate its transform without moving the labels. Recalculate on resize and font load. Keep inactive items legible, with a soft hover tint and visible keyboard focus.

Use links and aria-current for navigation. For true tab panels, implement tab semantics, arrow-key navigation and a selected panel. Preserve browser history when switching routes. On narrow screens shorten labels or allow the capsule to scroll and reveal the active item. Keep touch areas generous even when the visible pill is slim.

## 07 · Mirrored authentication transition

Use two complementary surfaces for related modes such as sign-in and registration. Pair short explanatory text with the active form. Switching modes exchanges their roles across the composition.

1. Move a single wide, clipped panel horizontally. It covers one side at rest, the whole form area at midpoint and the opposite side at the end. Do not rotate it.
2. Send the outgoing heading and supporting lines in the direction of travel. Stagger them slightly. Swap content while concealed.
3. Bring incoming text and fields into their final positions along the same axis. Reverse the travel on the return journey. Keep the change continuous without a blank frame or crossfade.
4. Keep the inactive form out of keyboard navigation. Move focus deliberately once the new mode is ready. Preserve typed values where appropriate and avoid accidental submission during the switch.
5. On small screens keep one readable form, shorten the travel and retain the direction cue. Use persistent field labels, password visibility controls, nearby validation and clear retry timing when applicable.

## 08 · Dimensional illustration and 3D motion

Choose a single object associated with the product. Build depth using layered front, back and side faces, a separate rotating part, soft occlusion, a grounded shadow and a faint accent ring. For a lock, let the dial turn independently while the body floats and small cubes orbit. For another product replace the object and keep the motion principles.

Use CSS perspective and preserve-3d on the illustration only. Nest wrappers for floating, rotation and local detail so transforms never overwrite each other. Use SVG for sharp silhouettes and light trails. Keep the object readable through its rotation. Provide a composed static view when effects are unavailable. Core interaction must work without WebGL. Never tilt text, forms, tables or instructional grids.

## 09 · File selection and progress feedback

For an import workflow, make the input area the dominant surface. Combine a clear heading, outline illustration, restrained dot pattern, dashed boundary, drop hint and a strong browse action. Show accepted formats and size limits in muted readable text drawn from actual rules. Keep a keyboard-accessible native file picker. Highlight valid drag-over and reset on drag leave.

| State | Visual response | Meaning |
| --- | --- | --- |
| Empty | Icon, task label, constraints and browse action | Ready for input |
| Selected | Trace a green circle, draw the check, settle with a small pop | File selected locally |
| Ready | Name, size, replace or remove, main action | User can proceed |
| Processing | Spinner or measured progress, stable action label | Work is underway |
| Complete | Explicit confirmation and clear next destination | Service confirmed success |
| Error | Specific cause and recovery action | User can correct or retry |

Restart the check animation on each valid selection. Clear old success on replacement. Never claim an upload or save from selection alone. Use determinate progress only with real progress data. Announce changes through a polite live region. Preserve the selected item after a retryable failure when safe.

## 10 · Search, lists and continuity after saving

Keep long collections in a dedicated section when the main task is creation. Float a centred rounded search field above the list, visually separate from the table container. Give it a leading search symbol, a persistent accessible label, a clear action and a soft layered shadow. Distinguish an empty collection from an unsuccessful search.

Use a shallow continuous themed header band across all columns. Avoid gaps, individual header pills and tall labels. Use subtle row separators, aligned values, format icons, compact status marks and distinct actions. Preserve readable filenames and reveal full truncated values. On mobile prioritise identity and actions, grouping secondary metadata beneath the label.

After a confirmed save, give a specific receipt, open the relevant collection when that fits the workflow, reveal the new record first and tint it gently. Target its stable identifier. Clear a filter if it would hide the result and communicate that change. Remove the highlight on leaving the section. Returning should show the ordinary list. Never rely on a disappearing toast as the only confirmation.

## 11 · Deliberate destructive actions

Use a warning dialog for irreversible actions. Name the affected item, describe the permanent consequence and explain whether related records will disappear. Provide a clear Cancel action. For account removal include any required reauthentication. Start with focus on the safe option. Trap focus in the dialog, allow Escape before commitment and restore focus on close.

**Hold-to-confirm.** Label the control “Hold to delete · 2s”. On pointer down or a deliberate Space or Enter press, record a monotonic start time. Animate a red layer from the leading edge with linear progress equal to elapsed milliseconds divided by 2000, capped at 1. At one second it must be half full. At two seconds it becomes fully red and triggers the action exactly once. Keep the label legible throughout.

Reset progress on early release, leaving the target, pointer cancellation, lost capture, interrupted focus or hidden page. Ignore key repeats and prevent an ordinary click from bypassing the hold. Lock the action while the request runs. Show success only after confirmation. On failure retain the item, reset progress and explain the next step. Offer an accessible alternative such as a separate explicit confirmation for users unable to hold. A confirmation gesture is a usability safeguard. Enforce permission checks independently.

## 12 · Step-by-step process visualization

Use a straight-on stage with subtle depth from shadows, layered faces and highlights. Keep the moving content largest. Use short captions and compact controls. For related demonstrations offer a clearly selected mode after input selection. Make prerequisites evident and unlock later stages when ready. Keep the selected mode consistent across explanations, steps and results.

**Motion vocabulary**

| Skill | Treatment | Purpose |
| --- | --- | --- |
| Assemble and unfold | Move individual values from a row into their destination cells | Preserve the origin of each value |
| Replace and substitute | Briefly lift or turn only the changed face | Identify the changed entries |
| Shift | Slide items along their actual paths, including wraparound | Show reordering |
| Mix | Highlight the source group, show the fixed input and resulting group together | Explain a transformation without crowded text |
| Fuse and merge | Bring two inputs toward one result with a short emphasis | Show a combined output |
| Fold and reveal | Return the result to a row with readable labels | Make the final state easy to compare |

For a data lesson, start with the original values and their representations aligned beneath them. Let Next trigger the rearrangement. Show only the inputs used at that step, the operation sign and the result. Keep a stable stage while stepping backward, forward or replaying. If autoplay is useful, provide pause, replay and speed controls. Cancel stale timers on mode changes. Show a textual equivalent for each step. Avoid displaying artificial steps as real processing.

## 13 · Motion choreography and performance

These are recommended starting values for a new product. Adjust for distance, device and content. The two-second confirmation is an interaction rule.

| Interaction | Timing | Direction and easing |
| --- | --- | --- |
| Press and release | 90–150 ms | Slight compression, quick ease-out |
| Hover and focus | 140–200 ms | Gentle lift or ring, no layout shift |
| Pill selection | 240–340 ms | Smooth horizontal travel, ease-in-out |
| Section entry | 200–320 ms | Settle from 6–12 px below, light opacity change |
| Authentication panel | 680–900 ms | Symmetric acceleration and deceleration |
| Authentication text | 250–380 ms per phase | Out before midpoint, in after cover, 35–55 ms stagger |
| Success check | 450–700 ms total | Trace circle, draw tick, settle from a slight overshoot |
| New item receipt | About 5 seconds | Readable message, separate from temporary row tint |
| Dialog | 160–230 ms | Dim background, settle from 98% scale |
| Process step | 350–700 ms | Stagger related cells by 25–50 ms, finish together |
| Particle drift | 12–24 seconds | Small alternating movement, staggered sparkle |
| Object float and orbit | 4–7 seconds and 14–24 seconds | Smooth vertical loop and continuous linear orbit |
| Hold to confirm | Exactly 2000 ms | Linear fill, immediate reset on cancellation |

Use ease-out such as cubic-bezier(.2,.75,.25,1) for arrivals and cubic-bezier(.65,0,.35,1) for mirrored travel. Keep related effects on a common timeline. Reserve linear easing for continuous rotation and measured progress. Every button needs a perceivable response. A local state change is enough for small actions.

Animate transforms and opacity wherever possible. Trace SVG paths with stroke dash offsets. Cache layout measurements, animate the difference between old and new positions and avoid reading layout on every frame. Use requestAnimationFrame for measured continuous progress. Avoid large animated blurs, repeated full-screen repainting and blanket transition rules. Pause ambient effects offscreen and in background tabs. Clean up observers, listeners and timers on exit.

## 14 · Responsive design and accessibility

- Test at 360, 390, 768, 1024 and 1440 px widths and at 200% zoom. Let the content determine breakpoints. Stack supporting content before shrinking controls or type.
- Keep primary actions reachable by touch. Aim for 44 px targets even on visually compact controls. Never hide essential actions behind hover.
- Use semantic headings, landmarks, form labels and buttons. Preserve logical focus order when surfaces move. Provide text for status changes and descriptive names for graphics that carry information.
- Check contrast in all five palettes. Aim for 4.5:1 for normal text and 3:1 for large text and essential interface boundaries. Test the lightest part of gradient backgrounds. Pair colour with labels or shapes.
- Respect reduced motion. Stop particles, floating, orbit and automatic playback. Replace sweeping transitions with an immediate state change. Keep progress, success and error meaning through static icons and text. Preserve the real hold duration and provide elapsed feedback.
- Plan for slow requests, empty data, long names, failed saves, repeated taps, expired sessions and interrupted transitions. Keep useful input when recovery is possible. Explain what happened and what the user can do next.

## 15 · Delivery checklist

1. Identify the primary task at a glance. Verify that summary tiles and decoration remain secondary.
2. Navigate with mouse, touch and keyboard. Check selected pill edges, focus, back navigation and narrow screens.
3. Switch palettes on multiple pages. Confirm readable labels, diagrams, search results and dialog controls after reload.
4. Reverse the authentication transition quickly. Verify that text moves with the panel and hidden fields never receive focus.
5. Test a successful action and a failure. Check that local selection, processing and confirmed completion are separate states.
6. Interrupt a destructive hold halfway, then complete it on a disposable test item. Confirm cancellation and a single committed action.
7. Replay a demonstration, switch modes and enable reduced motion. Check that all final values remain legible and accurate.
8. Review the implemented screens at phone and desktop widths. Remove unnecessary motion, decorative containers and repeated instructions.

## Reusable prompt

“Apply the attached DocuSafe UI and UX skill to [product]. The main user task is [task]. Keep the existing functionality and product language. Use the default light palette, compact pill navigation, restrained depth and purposeful transitions. Adapt the patterns to this product. Include responsive, accessible, loading, empty, error and success states. Verify the main journey on desktop and mobile.”
