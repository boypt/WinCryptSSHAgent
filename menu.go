package main

import (
	"github.com/buptczq/WinCryptSSHAgent/app"
	notification "github.com/hattya/go.notify/windows"
)

type Menu struct {
	menu     *notification.Menu
	icon     *notification.NotifyIcon
	handlers map[app.AppId]func()
	setups   map[app.AppId]func()
}

func NewMenu(icon *notification.NotifyIcon) *Menu {
	return &Menu{
		menu:     icon.CreateMenu(),
		icon:     icon,
		handlers: make(map[app.AppId]func()),
		setups:   make(map[app.AppId]func()),
	}
}

func (m *Menu) ResetSetups() {
	m.setups = make(map[app.AppId]func())
}

func isSetupItem(id app.AppId) bool {
	switch id {
	case app.APP_CYGWIN, app.APP_WSL, app.APP_WINSSH, app.APP_WSL2:
		return true
	default:
		return false
	}
}

func (m *Menu) Register(id app.AppId, name string, handler func()) {
	if isSetupItem(id) {
		m.setups[id] = handler
		return
	}
	m.menu.Item(name, uint(id))
	m.handlers[id] = handler
}

func (m *Menu) SetupHandler(id app.AppId) func() {
	return m.setups[id]
}

func (m *Menu) Handle(id app.AppId) {
	if handler, ok := m.handlers[id]; ok {
		handler()
	}
}
