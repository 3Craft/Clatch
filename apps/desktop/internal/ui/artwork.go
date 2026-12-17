package ui

import (
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

var plain = s.Of(s.BorderWidth(0), s.Background(s.Transparent), s.TextColor(accent), s.Hover(s.Background(tint)))

func outline(path string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg width="24" height="24" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
 <path d="` + path + `" stroke="currentColor" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`))
}

var icons = map[string]*ui.SVG{
	"settings": outline("M12 2l2 2 3-.2 1 2.9 2.8 1 .1 3 1.4 2.2-2 2.2-.3 3-3 1-1.5 2.5-3-.6-2.4 1.1-2.2-2.3-3-.3-.9-3L1.8 15l.7-3-1-2.6 2.5-2 .6-2.8 3-.5 2-2ZM16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0"),
	"shield":   outline("M12 2 3.5 5.3v6.2C3.5 16.7 7 20 12 22c5-2 8.5-5.3 8.5-10.5V5.3Z M8.5 11.8l2.4 2.4 4.8-5"),
	"list":     outline("M9 5h12M9 12h12M9 19h12M3 5l1 1 2-2M3 12l1 1 2-2M3 19l1 1 2-2"),
	"pulse":    outline("M2 12h5l3-9 4 18 3-9h5"),
	"laptop":   outline("M4 16V5q0-1 1-1h14q1 0 1 1v11M2 17h20l-1 2q-.5 1-2 1H5q-1.5 0-2-1Z"),
	"router":   outline("M4 11h16q2 0 2 2v5q0 2-2 2H4q-2 0-2-2v-5q0-2 2-2ZM5 11V4m14 7V4M6 15.5h.1m4 0h.1m4 0h4"),
	"right":    outline("m9 5 7 7-7 7"),
	"pause":    outline("M8 5v14M16 5v14"),
	"play":     outline("M6 4.5v15L19 12Z"),
	"refresh":  outline("M20 4v6h-6M4 20v-6h6M4.8 8a8.25 8.25 0 0 1 14.7 1M19.2 16a8.25 8.25 0 0 1-14.7-1"),
	"globe":    outline("M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c5.5 5 5.5 15 0 20-5.5-5-5.5-15 0-20Z"),
	"direct":   outline("M4 18 18 4M7 4h11v11M4 10v8q0 2 2 2h8"),
	"dns":      outline("M5 4h14q2 0 2 2v2q0 2-2 2H5q-2 0-2-2V6q0-2 2-2ZM5 14h14q2 0 2 2v2q0 2-2 2H5q-2 0-2-2v-2q0-2 2-2ZM7 7h.2M7 17h.2M11 7h5m-5 10h5"),
	"block":    outline("M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M5.3 5.3l13.4 13.4"),
	"search":   outline("M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5"),
	"check":    outline("M4 12l5 5L20 6"),
	"alert":    outline("M12 3 1.5 21h21ZM12 10v4m0 3v.2"),
}

func glyph(key string, n int) {
	ui.Icon(icons[key]).Style(s.Width(n), s.Height(n))
}

// One drawing changes both its mark and its palette. No per-frame parsing.
var (
	verifiedShield = shield("#39d9bb", "#009e9a", "#006269", "M-29-3l20 20 38-41")
	waitingShield  = shield("#ffca76", "#de8623", "#a05513", "M-13-22v41m26-41v41")
	warningShield  = shield("#ffca76", "#de8623", "#a05513", "M0-26V2m0 20v.5")
	unknownShield  = shield("#99b5d4", "#647fa2", "#365472", "M0-26V2m0 20v.5")
)

func shield(light, middle, deep, mark string) *ui.SVG {
	const drawing = `<svg xmlns="http://www.w3.org/2000/svg" width="420" height="236" viewBox="0 0 420 236" fill="none">
 <defs>
  <linearGradient id="face" x1=".18" y1="0" x2=".8" y2="1">
   <stop stop-color="LIGHT"/><stop offset=".52" stop-color="MID"/><stop offset="1" stop-color="DEEP"/>
  </linearGradient>
  <linearGradient id="rim" x1="0" y1=".1" x2=".86" y2=".88">
   <stop stop-color="#ffffff"/><stop offset=".44" stop-color="LIGHT"/><stop offset=".55" stop-color="white"/><stop offset="1" stop-color="LIGHT"/>
  </linearGradient>
  <path id="plate" d="M0-86C17-76 45-66 65-63Q72-62 72-54V-13C72 35 48 65 5 87Q0 90-5 87C-48 65-72 35-72-13V-54Q-72-62-65-63C-45-66-17-76 0-86Z"/>
 </defs>
 <g stroke="MID">
  <circle cx="228" cy="116" r="111" opacity=".21" stroke-dasharray="3 6"/>
  <circle cx="228" cy="116" r="96" fill="MID" fill-opacity=".04" stroke-opacity=".2"/>
  <g opacity=".34" stroke-width="1.4">
   <path d="M13 48h43l39 39h92M28 116h152M53 185l35-35h108M118 22l62 62"/>
   <path d="M289 86h46l45-45h40M289 116h131M288 150h48l47 47h37M292 174l39 39"/>
   <path opacity=".55" d="M22 64h26l38 38h91M72 135h98M282 101h60l46-46h32M289 134h60l45 46h26"/>
  </g>
 </g>
 <g stroke="#ffffff" stroke-width="2" fill="MID">
  <circle cx="28" cy="116" r="5"/><circle cx="88" cy="150" r="5"/><circle cx="118" cy="22" r="5"/>
  <circle cx="365" cy="56" r="5"/><circle cx="402" cy="116" r="5"/><circle cx="336" cy="150" r="5"/>
 </g>
 <g transform="translate(228 113)">
  <use href="#plate" fill="DEEP" transform="translate(0 5)"/>
  <use href="#plate" fill="url(#rim)" stroke="#ffffff" stroke-width="2"/>
  <use href="#plate" fill="url(#face)" transform="scale(.91)"/>
  <use href="#plate" stroke="white" stroke-opacity=".46" transform="scale(.86)"/>
  <path d="M0-77Q-28-62-59-57Q-65-56-65-49V-11Q-65 49 0 80Z" fill="white" opacity=".09"/>
  <path d="MARK" stroke="white" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>
 </g>
 </svg>`
	return ui.MustParseSVG([]byte(strings.NewReplacer("LIGHT", light, "MID", middle, "DEEP", deep, "MARK", mark).Replace(drawing)))
}
