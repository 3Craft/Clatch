package client

import (
	"context"
	"time"
)

// LocalProxyNode describes a non-secret server address read from a local proxy
// configuration file. Never store or expose credentials or subscription URLs.
type LocalProxyNode struct {
	Host  string
	Names []string
	IsIP  bool
}

type LocalProxyReport struct {
	Checked time.Time
	Sources []LocalProxySource
}

type LocalProxySource struct {
	Source string // e.g. "Clash Verge"
	Config string // basename only, e.g. "clash-verge.yaml"
	Nodes  []LocalProxyNode
}

type LocalProxyDiscoverer interface {
	DiscoverLocalNodes(context.Context) LocalProxyReport
}

type localDiscoverySession struct {
	cancel   context.CancelFunc
	revision uint64
}

func (c *Controller) stopLocalDiscovery() {
	s := &c.localDiscovery
	s.revision++
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	c.state.DiscoveringNodes = false
}

// DiscoverLocalNodes reads supported local proxy configurations (read-only,
// no network requests or DNS resolution) and publishes the discovered server
// candidates for the Direct list import dialog.
func (c *Controller) DiscoverLocalNodes() {
	d, ok := c.discoverer()
	if !ok || c.closed || c.state.Locked() || c.state.DiscoveringNodes {
		return
	}
	c.stopLocalDiscovery()
	s := &c.localDiscovery
	rev := s.revision
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s.cancel = cancel
	c.state.DiscoveringNodes = true
	c.publish()
	go func() {
		defer cancel()
		report := d.DiscoverLocalNodes(ctx)
		report.Checked = time.Now()
		c.dispatch(func() {
			if c.closed || rev != s.revision {
				return
			}
			s.cancel = nil
			c.state.DiscoveringNodes = false
			c.state.LocalProxy = &report
			c.publish()
		})
	}()
}

func (c *Controller) discoverer() (LocalProxyDiscoverer, bool) {
	if c.unix != nil {
		d, ok := c.unix.(LocalProxyDiscoverer)
		return d, ok
	}
	if c.win != nil {
		d, ok := c.win.(LocalProxyDiscoverer)
		return d, ok
	}
	return nil, false
}
