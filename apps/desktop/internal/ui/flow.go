package ui

import (
	"net/netip"
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

type flowForm struct {
	transport, port, source, device *ui.Signal[string]
	observed                        *ui.Signal[observation]
}

type observation struct {
	address, rule, at, source, ruleID string
	flow                              client.Flow
}

func newFlowForm() flowForm {
	return flowForm{ui.NewSignal("IP"), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(observation{})}
}

func (f flowForm) reset() {
	f.transport.Set("IP")
	f.port.Set("")
	f.source.Set("")
	f.device.Set("")
	f.observed.Set(observation{})
}

func (f flowForm) value() (client.Flow, error) {
	proto := f.transport.Get()
	if proto == "IP" {
		return client.Flow{}, nil
	}
	return client.ParseFlow(proto, strings.TrimSpace(f.port.Get()), strings.TrimSpace(f.source.Get()), strings.TrimSpace(f.device.Get()))
}

func (m *Model) inspectBlock(b client.Block) {
	ip := b.Target.Addr().Unmap()
	st := m.Control.State()
	if !ip.IsValid() || ip.Zone() != "" || !st.Can(client.ExplainAddress) {
		return
	}
	m.flow.reset()
	f := client.Flow{}
	if proto := strings.ToLower(b.Protocol); (proto == "tcp" || proto == "udp") && b.Target.Port() != 0 {
		f.Protocol, f.Port, f.SourcePort = proto, b.Target.Port(), b.Source.Port()
		if st.Mac && (client.Flow{Interface: b.Interface}).Valid() {
			f.Interface = b.Interface
		}
		m.flow.transport.Set(strings.ToUpper(proto))
		m.flow.port.Set(strconv.Itoa(int(f.Port)))
		if f.SourcePort != 0 {
			m.flow.source.Set(strconv.Itoa(int(f.SourcePort)))
		}
		m.flow.device.Set(f.Interface)
	}
	m.address.Set(ip.String())
	o := observation{address: ip.String(), flow: f, rule: b.Rule, at: b.At.Local().Format("15:04:05")}
	if src := b.Source.Addr(); src.IsValid() {
		o.source = src.String()
	}
	if b.FilterID != 0 {
		o.ruleID = "WFP #" + strconv.FormatUint(b.FilterID, 10)
	} else if st.Mac {
		o.ruleID = "PF #" + strconv.FormatUint(uint64(b.RuleNumber), 10)
	}
	m.flow.observed.Set(o)
	m.Navigate(Overview)
	if m.Reveal != nil {
		m.Reveal()
	}
	if !st.Linux {
		m.Control.ExplainFlow(ip, f)
	}
}

func (m *Model) forgetBlock() {
	old := m.flow.observed.Peek()
	m.Control.ForgetLookup(old.address, old.flow)
	// The same IP may now belong to a separate, user-edited query.
	if flow, err := m.flow.value(); err == nil && flow == old.flow && old.address != "" && old.address == m.address.Peek() {
		m.address.Set("")
		m.flow.reset()
	}
	m.flow.observed.Set(observation{})
}

func (m *Model) connectionFields(l i18n.Locale, st *client.State) {
	t := l.Text
	f := m.flow
	ui.Show(func() bool { return f.transport.Get() != "IP" }, func() {
		ui.Row().Style(s.Gap(12)).Children(func() {
			field := func(label, hint string, value *ui.Signal[string]) {
				ui.Row().Style(grow, s.Gap(6)).Children(func() {
					ui.Text(label).Style(caption)
					ui.TextInput(value).Placeholder(hint).Label(label).Style(grow)
				})
			}
			field(t("Destination port", "目标端口"), "1-65535", f.port)
			field(t("Source port", "源端口"), t("Optional", "可选"), f.source)
			if !st.Windows() {
				field(t("Interface", "出口接口"), t("Optional", "可选"), f.device)
			}
		})
	})
	ui.Show(func() bool {
		o := f.observed.Get()
		flow, err := f.value()
		return o.address != "" && o.address == strings.TrimSpace(m.address.Get()) && err == nil && flow == o.flow
	}, func() {
		ui.Text(func() string {
			o := f.observed.Get()
			text := t("Recorded block  ", "当时拦截  ") + o.at + "  " + reason(l, o.rule) + "  (" + o.rule + ")"
			if o.ruleID != "" {
				text += "   " + o.ruleID
			}
			if o.source != "" {
				text += t("   From ", "   来源 ") + o.source
			}
			return text
		}).Style(caption)
	})
}

// A result is specific to the exact endpoint and optional PF interface.
func (m *Model) displayedExplanation() *client.Explanation {
	v := m.state.Get().Explanation
	f, err := m.flow.value()
	ip, ipErr := netip.ParseAddr(strings.TrimSpace(m.address.Get()))
	if err != nil || ipErr != nil || v == nil || v.Address != ip.String() || v.Flow != f {
		return nil
	}
	return v
}
