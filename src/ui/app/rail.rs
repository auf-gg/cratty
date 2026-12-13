use super::*;
use gpui_kit::component::menu::{ContextMenuExt as _, DropdownMenu as _, PopupMenuItem};
use std::borrow::Cow;

/// Host being dragged across the left panel to another place or group.
#[derive(Clone)]
pub(super) struct HostDrag {
    vault: String,
    target: String,
    group: String,
    title: SharedString,
}

/// Open session being dragged to another place in the list.
#[derive(Clone)]
struct TabDrag {
    index: usize,
    title: SharedString,
}

/// The row being dragged in the left panel: it looks selected until it is dropped.
#[derive(Clone, PartialEq)]
pub(super) enum Dragging {
    Tab(usize),
    Host {
        vault: String,
        target: String,
        grouped: bool,
    },
}

/// Where the dragged row lands if it is dropped now.
#[derive(Clone, PartialEq)]
pub(super) struct DropSpot {
    /// The row under the cursor that chose the spot: it gives it up when the cursor leaves.
    by: SharedString,
    mark: Mark,
    place: Place,
}

/// The row that draws the line of the spot: on its top edge or, `below`, on its bottom one.
/// A line between two rows is drawn by the lower one: it is painted later, so the
/// background of the upper one cannot cover it.
#[derive(Clone, PartialEq)]
pub(super) struct Mark {
    row: SharedString,
    below: bool,
}

#[derive(Clone, PartialEq)]
pub(super) enum Place {
    /// Before the session now at this index; the number of sessions means at the end.
    Tab(usize),
    /// Into `group` of the dragged host's vault, before or `after` the `anchor` host;
    /// without an anchor the group has no hosts.
    Host {
        group: String,
        anchor: Option<String>,
        after: bool,
    },
}

/// What follows the cursor while a host or a session is dragged.
struct DragPreview(SharedString);

impl Render for DragPreview {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_2()
            .py_1()
            .rounded_md()
            .bg(cx.theme().popover)
            .border_1()
            .border_color(cx.theme().border)
            .text_sm()
            .child(self.0.clone())
    }
}

fn tab_row_id(index: usize) -> SharedString {
    SharedString::from(format!("rail-tab-{index}"))
}

pub(super) fn host_row_id(vault: &str, target: &str) -> SharedString {
    SharedString::from(format!("rail-host-{vault}-{target}"))
}

impl AppView {
    /// While a `T` is dragged over the row, `spot` chooses where it would land, given
    /// whether the cursor is in the lower half of the row; `None` where a drop would
    /// change nothing. The drop itself is caught by the whole panel (see `rail`).
    pub(super) fn drop_spot_from<T: 'static, E: InteractiveElement>(
        element: E,
        row: SharedString,
        spot: impl Fn(&T, bool) -> Option<(Mark, Place)> + 'static,
        cx: &mut Context<Self>,
    ) -> E {
        element.on_drag_move::<T>(cx.listener(
            move |this, event: &gpui_kit::DragMoveEvent<T>, _window, cx| {
                let position = event.event.position;
                // A pixel wider: the gaps between rows belong to them too.
                let next = if event.bounds.dilate(px(1.)).contains(&position) {
                    spot(event.drag(cx), position.y > event.bounds.center().y).map(
                        |(mark, place)| DropSpot {
                            by: row.clone(),
                            mark,
                            place,
                        },
                    )
                } else if this.drop_spot.as_ref().is_some_and(|spot| spot.by == row) {
                    None
                } else {
                    return;
                };
                if this.drop_spot != next {
                    this.drop_spot = next;
                    cx.notify();
                }
            },
        ))
    }

    fn drop_mark(&self, row: &str) -> Option<&Mark> {
        self.drop_spot
            .as_ref()
            .map(|spot| &spot.mark)
            .filter(|mark| mark.row == row)
    }

    /// The line on the row's edge where the dragged row will land: ▸━━━━◂.
    pub(super) fn drop_line(&self, row: &str, cx: &App) -> Option<AnyElement> {
        let below = self.drop_mark(row)?.below;
        let color = cx.theme().drag_border;
        let caret = |path: &'static str| {
            gpui_kit::svg()
                .path(path)
                .flex_shrink_0()
                .w(px(6.))
                .h(px(10.))
                .text_color(color)
        };
        Some(
            h_flex()
                .absolute()
                // The carets stick out into the panel's margin.
                .left(px(-3.))
                .right(px(-3.))
                .h(px(10.))
                // Centered on the gap between two rows.
                .map(|line| if below { line.bottom(px(-6.)) } else { line.top(px(-6.)) })
                .items_center()
                .child(caret("icons/caret-right.svg"))
                .child(div().flex_1().h(px(2.)).bg(color))
                .child(caret("icons/caret-left.svg"))
                .into_any_element(),
        )
    }

    /// Spot for a host dropped on a host row of `group`: before or after it. `prev` and
    /// `next` are the rows around it in the list.
    #[allow(clippy::too_many_arguments)]
    fn host_spot(
        drag: &HostDrag,
        lower: bool,
        vault: &str,
        group: &str,
        target: &str,
        prev: Option<&str>,
        next: Option<&str>,
    ) -> Option<(Mark, Place)> {
        if drag.vault != vault {
            return None;
        }
        let beside = if lower { next } else { prev };
        let same_group = proto::GroupRecord::key(&drag.group) == proto::GroupRecord::key(group);
        // Next to itself the host stays where it is.
        if same_group && (drag.target == target || beside == Some(drag.target.as_str())) {
            return None;
        }
        let mark = match next.filter(|_| lower) {
            Some(next) => Mark {
                row: host_row_id(vault, next),
                below: false,
            },
            None => Mark {
                row: host_row_id(vault, target),
                below: lower,
            },
        };
        Some((
            mark,
            Place::Host {
                group: group.trim().to_owned(),
                anchor: Some(target.to_owned()),
                after: lower,
            },
        ))
    }

    /// Spot for a host dropped on a group's row: first in that group.
    pub(super) fn group_spot(
        drag: &HostDrag,
        vault: &str,
        group: &str,
        first: &str,
        row: &SharedString,
        collapsed: bool,
    ) -> Option<(Mark, Place)> {
        let same_group = proto::GroupRecord::key(&drag.group) == proto::GroupRecord::key(group);
        if drag.vault != vault || (same_group && drag.target == first) {
            return None;
        }
        // A collapsed group shows no hosts: the line goes under its row.
        let mark = if collapsed {
            Mark {
                row: row.clone(),
                below: true,
            }
        } else {
            Mark {
                row: host_row_id(vault, first),
                below: false,
            }
        };
        Some((
            mark,
            Place::Host {
                group: group.trim().to_owned(),
                anchor: Some(first.to_owned()),
                after: false,
            },
        ))
    }

    fn drop_tab(&mut self, drag: &TabDrag, cx: &mut Context<Self>) {
        if let Some(DropSpot {
            place: Place::Tab(slot),
            ..
        }) = self.drop_spot.take()
        {
            // Once the session is taken out, the places below it move up by one.
            let to = if slot > drag.index { slot - 1 } else { slot };
            self.move_tab(drag.index, to, cx);
        }
    }

    fn drop_host(&mut self, drag: &HostDrag, cx: &mut Context<Self>) {
        if let Some(DropSpot {
            place: Place::Host {
                group,
                anchor,
                after,
            },
            ..
        }) = self.drop_spot.take()
        {
            let target = drag.target.clone();
            self.persist(&drag.vault, cx, |unlocked, store| {
                unlocked.move_host(store, &target, &group, anchor.as_deref(), after)
            });
        }
    }

    /// The "No group" spot at the end of the vault while a host is dragged out of a group;
    /// `last` is the last host without a group in the list.
    fn ungroup_zone(&self, vault: &str, last: Option<&str>, cx: &mut Context<Self>) -> Option<AnyElement> {
        let dragged_out = matches!(
            &self.dragging,
            Some(Dragging::Host { vault: from, grouped: true, .. }) if from == vault
        );
        if !dragged_out {
            return None;
        }
        let theme = cx.theme().clone();
        let id = SharedString::from(format!("rail-ungroup-{vault}"));
        let chosen = self.drop_mark(&id).is_some();
        let zone = Self::rail_row(id.clone(), false, cx)
            .h(px(30.))
            .mt_1()
            .justify_center()
            .border_1()
            .border_color(if chosen { theme.drag_border } else { theme.border })
            .child(
                Label::new(t!("rail.no_group"))
                    .text_xs()
                    .text_color(if chosen {
                        theme.drag_border
                    } else {
                        theme.muted_foreground
                    }),
            );
        let (vault, last) = (vault.to_owned(), last.map(str::to_owned));
        let mark = Mark {
            row: id.clone(),
            below: false,
        };
        Some(
            Self::drop_spot_from(
                zone,
                id,
                move |drag: &HostDrag, _lower| {
                    (drag.vault == vault).then(|| {
                        (
                            mark.clone(),
                            Place::Host {
                                group: String::new(),
                                anchor: last.clone(),
                                after: true,
                            },
                        )
                    })
                },
                cx,
            )
            .into_any_element(),
        )
    }

    pub(super) fn rail(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let theme = cx.theme().clone();
        let locked = !self.any_unlocked();
        let query = self.form.line.read(cx).value().trim().to_string();

        let sessions: Vec<AnyElement> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(index, tab)| self.session_row(index, tab, cx))
            .collect();

        let vault_groups: Vec<AnyElement> = self
            .listed()
            .map(|(ix, _)| ix)
            .collect::<Vec<_>>()
            .into_iter()
            .map(|ix| self.vault_group(ix, &query, cx))
            .collect();

        let looks_like_address = !query.is_empty() && connect::parse_target(&query).is_ok();

        Some(
            v_flex()
                .w(px(self.settings.rail_width))
                .h_full()
                .flex_shrink_0()
                .bg(theme.sidebar)
                .border_r_1()
                .border_color(theme.border)
                // The whole panel takes the drop, so that a row let go over the gap
                // between rows still lands where the line shows.
                .on_drop(cx.listener(|this, drag: &TabDrag, _window, cx| this.drop_tab(drag, cx)))
                .on_drop(cx.listener(|this, drag: &HostDrag, _window, cx| this.drop_host(drag, cx)))
                // Dropped where it is not accepted (for example, onto
                // itself), the row is removed by gpui without a redraw — and the
                // drag hint freezes. We redraw ourselves.
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _, _window, cx| {
                        if this.dragging.take().is_some() {
                            cx.notify();
                        }
                    }),
                )
                .child(
                    h_flex()
                        .px_3()
                        .pt_3()
                        .pb_2()
                        .gap_1()
                        .items_center()
                        .child(div().flex_1().child(Input::new(&self.form.line).small()))
                        .child(
                            Button::new("rail-new-host")
                                .ghost()
                                .small()
                                .icon(Icon::new(IconName::Plus))
                                .tooltip(if locked {
                                    t!("rail.new_host_locked")
                                } else {
                                    t!("rail.new_host")
                                })
                                .disabled(locked)
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.new_host(window, cx)),
                                ),
                        )
                        .child(self.pin_button(Edge::Rail, cx)),
                )
                .child(
                    v_flex()
                        .id("rail-scroll")
                        .flex_grow_1()
                        .min_h(px(0.))
                        .overflow_y_scrollbar()
                        .px_2()
                        .pb_2()
                        .gap_4()
                        .child(self.local_terminal_row(cx))
                        .when(looks_like_address, |this| {
                            this.child(self.rail_group(
                                t!("rail.group_connect"),
                                vec![self.address_row(&query, cx)],
                                cx,
                            ))
                        })
                        .when(!sessions.is_empty(), |this| {
                            this.child(self.rail_group(t!("rail.group_sessions"), sessions, cx))
                        })
                        .children(self.import_notice_box(cx))
                        .children(vault_groups)
                        .child(self.new_vault_row(cx)),
                )
                .child(self.rail_footer(cx))
                .into_any_element(),
        )
    }

    /// The first row of the list: a local terminal with the chosen shell, and on its
    /// right a menu of the shells of this computer, which only chooses one.
    fn local_terminal_row(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let hover_bg = theme.secondary_hover;
        let shells = shells::all();
        let chosen = self.local_shell();
        let view = cx.entity();
        h_flex()
            .h(px(30.))
            .pr_1()
            .items_center()
            .rounded(px(7.))
            .hover(move |style| style.bg(hover_bg))
            .child(
                h_flex()
                    .id("rail-local-terminal")
                    .flex_1()
                    .min_w(px(0.))
                    .h_full()
                    .px_2()
                    .gap_2()
                    .items_center()
                    .child(
                        Icon::empty()
                            .path("icons/square-terminal.svg")
                            .small()
                            .text_color(theme.muted_foreground),
                    )
                    .child(
                        div().flex_1().min_w(px(0.)).overflow_hidden().child(
                            Label::new(t!("rail.local_terminal"))
                                .text_sm()
                                .line_clamp(1)
                                .text_ellipsis(),
                        ),
                    )
                    .child(
                        Label::new(SharedString::from(chosen.name.clone()))
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .line_clamp(1),
                    )
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.spawn_local_tab(this.local_shell(), cx)
                    })),
            )
            .when(shells.len() > 1, |row| {
                row.child(
                    Button::new("rail-local-shells")
                        .ghost()
                        .xsmall()
                        .icon(
                            Icon::empty()
                                .path("icons/chevron-down.svg")
                                .text_color(theme.muted_foreground),
                        )
                        .tooltip(t!("rail.local_shells"))
                        .dropdown_menu_with_anchor(
                            gpui_kit::Anchor::TopRight,
                            move |menu, _window, _cx| {
                                shells.iter().fold(menu, |menu, shell| {
                                    let view = view.clone();
                                    menu.item(
                                        PopupMenuItem::new(shell.name.clone())
                                            .checked(shell.id == chosen.id)
                                            .on_click(move |_, _window, cx| {
                                                view.update(cx, |this, cx| {
                                                    this.choose_local_shell(shell, cx)
                                                });
                                            }),
                                    )
                                })
                            },
                        ),
                )
            })
            .into_any_element()
    }

    fn vault_group(&self, ix: usize, query: &str, cx: &mut Context<Self>) -> AnyElement {
        let slot = &self.vaults[ix];
        let id = slot.id.clone();
        // While searching, vaults are expanded: otherwise matches are not visible.
        let collapsed = query.is_empty() && self.is_vault_collapsed(&id);
        let mut last_ungrouped = None;
        let rows: Vec<AnyElement> = match slot.session.unlocked() {
            _ if collapsed => Vec::new(),
            None => vec![self.locked_row(ix, cx)],
            Some(unlocked) => {
                let saved: Vec<HostRecord> = unlocked
                    .hosts()
                    .into_iter()
                    .map(|entry| entry.host)
                    .filter(|host| host.matches(query))
                    .collect();
                if saved.is_empty() {
                    vec![self.empty_row(
                        if query.is_empty() {
                            t!("rail.no_hosts")
                        } else {
                            t!("rail.nothing_found")
                        },
                        cx,
                    )]
                } else {
                    let mut rows = Vec::new();
                    // Groups first, alphabetically, then hosts without a group.
                    for group in unlocked.groups() {
                        let key = proto::GroupRecord::key(&group.name);
                        let members: Vec<&HostRecord> = saved
                            .iter()
                            .filter(|host| proto::GroupRecord::key(&host.group) == key)
                            .collect();
                        let Some(first) = members.first().map(|host| host.target()) else {
                            continue;
                        };
                        // While searching, groups are expanded: otherwise matches are not visible.
                        let collapsed =
                            query.is_empty() && self.is_group_collapsed(&id, &group.name);
                        rows.push(self.group_row(&id, &group, members.len(), &first, collapsed, cx));
                        if !collapsed {
                            rows.extend(self.host_rows(&id, &group.name, &members, cx));
                        }
                    }
                    let ungrouped: Vec<&HostRecord> = saved
                        .iter()
                        .filter(|host| host.group.trim().is_empty())
                        .collect();
                    last_ungrouped = ungrouped.last().map(|host| host.target());
                    rows.extend(self.host_rows(&id, "", &ungrouped, cx));
                    rows
                }
            }
        };

        v_flex()
            .gap_px()
            .child(self.vault_header(ix, collapsed, cx))
            .children(rows)
            .children(if collapsed {
                None
            } else {
                self.ungroup_zone(&id, last_ungrouped.as_deref(), cx)
            })
            .into_any_element()
    }

    /// Rows of the hosts of one group (an empty name: without a group), top to bottom.
    fn host_rows(
        &self,
        vault: &str,
        group: &str,
        members: &[&HostRecord],
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let targets: Vec<String> = members.iter().map(|host| host.target()).collect();
        members
            .iter()
            .enumerate()
            .map(|(index, host)| {
                let around = (
                    index.checked_sub(1).map(|prev| targets[prev].clone()),
                    targets.get(index + 1).cloned(),
                );
                self.saved_row(vault, group, (*host).clone(), around, cx)
            })
            .collect()
    }

    fn rail_group(&self, title: impl Into<SharedString>, rows: Vec<AnyElement>, cx: &App) -> AnyElement {
        v_flex()
            .gap_px()
            .child(
                div().h(px(22.)).px_2().flex().items_center().child(
                    Label::new(title.into())
                        .text_xs()
                        .font_medium()
                        .text_color(cx.theme().muted_foreground),
                ),
            )
            .children(rows)
            .into_any_element()
    }

    pub(super) fn rail_row(
        id: SharedString,
        selected: bool,
        cx: &App,
    ) -> gpui_kit::Stateful<gpui_kit::Div> {
        let theme = cx.theme();
        let (selected_bg, hover_bg) = (theme.secondary_active, theme.secondary_hover);
        h_flex()
            .id(id)
            .px_2()
            .gap_2()
            .items_center()
            .rounded(px(7.))
            .when(selected, |this| this.bg(selected_bg))
            .when(!selected, |this| {
                this.hover(move |style| style.bg(hover_bg))
            })
    }

    fn session_row(&self, index: usize, tab: &SessionTab, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let selected = self.dragging == Some(Dragging::Tab(index))
            || (!self.showing_page && self.active == Some(index));
        let marker = if tab.is_files() {
            Icon::empty()
                .path("icons/folder.svg")
                .small()
                .text_color(theme.muted_foreground)
                .into_any_element()
        } else if let Some(editor) = tab.editor() {
            if editor.read(cx).is_dirty() {
                Self::dot(theme.warning)
            } else {
                Icon::empty()
                    .path("icons/file.svg")
                    .small()
                    .text_color(theme.muted_foreground)
                    .into_any_element()
            }
        } else if tab.is_closed(cx) {
            Self::dot(theme.danger)
        } else if tab.terminal().is_some_and(|view| {
            matches!(
                view.read(cx).status(),
                crate::ui::terminal::Status::Connecting { .. }
            )
        }) {
            Self::dot(theme.warning)
        } else {
            Self::dot(theme.success)
        };

        let id = tab_row_id(index);
        let count = self.tabs.len();
        let row = Self::rail_row(id.clone(), selected, cx)
            .h(px(30.))
            .child(div().w(px(16.)).flex().justify_center().child(marker));
        let row = Self::drop_spot_from(
            row,
            id.clone(),
            move |drag: &TabDrag, lower| {
                let slot = index + usize::from(lower);
                // Next to itself the session stays where it is.
                if slot == drag.index || slot == drag.index + 1 {
                    return None;
                }
                let mark = if slot < count {
                    Mark {
                        row: tab_row_id(slot),
                        below: false,
                    }
                } else {
                    Mark {
                        row: tab_row_id(count - 1),
                        below: true,
                    }
                };
                Some((mark, Place::Tab(slot)))
            },
            cx,
        );
        let line = self.drop_line(&id, cx);

        if let Some(renaming) = self.renaming.as_ref().filter(|renaming| renaming.index == index) {
            return row
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .capture_key_down(cx.listener(
                            |this, event: &gpui_kit::KeyDownEvent, _window, cx| {
                                if event.keystroke.key == "escape" {
                                    cx.stop_propagation();
                                    this.finish_rename(false, true, cx);
                                }
                            },
                        ))
                        .child(Input::new(&renaming.input).small()),
                )
                .children(line)
                .into_any_element();
        }

        let view = cx.entity();
        let drag = TabDrag {
            index,
            title: tab.title.clone(),
        };
        row.on_drag(drag, {
            let view = view.clone();
            move |drag: &TabDrag, _, _window, cx| {
                view.update(cx, |this, _| {
                    this.dragging = Some(Dragging::Tab(drag.index));
                    this.drop_spot = None;
                });
                cx.new(|_| DragPreview(drag.title.clone()))
            }
        })
        .child(
            div().flex_1().min_w(px(0.)).overflow_hidden().child(
                Label::new(tab.title.clone())
                    .text_sm()
                    .when(selected, |this| this.font_medium())
                    .line_clamp(1)
                    .text_ellipsis(),
            ),
        )
        .child(
            Button::new(SharedString::from(format!("rail-close-{index}")))
                .ghost()
                .xsmall()
                .icon(Icon::new(IconName::Close))
                .tooltip(t!("rail.close"))
                .on_click(cx.listener(move |this, _, _window, cx| {
                    cx.stop_propagation();
                    this.close_tab(index, cx)
                })),
        )
        .on_mouse_down(
            MouseButton::Middle,
            cx.listener(move |this, _, _window, cx| this.close_tab(index, cx)),
        )
        .on_click(cx.listener(move |this, event: &gpui_kit::ClickEvent, window, cx| {
            if event.click_count() >= 2 {
                this.start_rename(index, window, cx);
            } else {
                this.select(index, cx);
            }
        }))
        .context_menu(move |menu, _window, _cx| {
            let rename = {
                let view = view.clone();
                PopupMenuItem::new(t!("rail.menu_rename"))
                    .icon(Icon::empty().path("icons/pencil.svg"))
                    .on_click(move |_, window, cx| {
                        view.update(cx, |this, cx| this.start_rename(index, window, cx));
                    })
            };
            let close = {
                let view = view.clone();
                PopupMenuItem::new(t!("rail.close"))
                    .icon(Icon::new(IconName::Close))
                    .on_click(move |_, _window, cx| {
                        view.update(cx, |this, cx| this.close_tab(index, cx));
                    })
            };
            menu.item(rename).item(PopupMenuItem::separator()).item(close)
        })
        .children(line)
        .into_any_element()
    }

    pub(super) fn dot(color: gpui_kit::Hsla) -> AnyElement {
        div()
            .size(px(7.))
            .rounded_full()
            .bg(color)
            .into_any_element()
    }

    /// A host row; `group` is the group it is shown in (empty: none), `around` the
    /// targets of the rows above and below it there.
    fn saved_row(
        &self,
        vault: &str,
        group: &str,
        host: HostRecord,
        around: (Option<String>, Option<String>),
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme().clone();
        let target = host.target();
        let title = host.title();
        let view = cx.entity();
        let (vault, open_target) = (vault.to_owned(), target.clone());
        let menu_vault = vault.clone();
        let menu_target = target.clone();
        let drag = HostDrag {
            vault: vault.clone(),
            target: target.clone(),
            group: host.group.trim().to_owned(),
            title: SharedString::from(title.clone()),
        };
        let in_group = !group.is_empty();
        let id = host_row_id(&vault, &target);
        let dragged = matches!(
            &self.dragging,
            Some(Dragging::Host { vault: from, target: dragged, .. })
                if *from == vault && *dragged == target
        );
        let line = self.drop_line(&id, cx);

        let row = Self::rail_row(id.clone(), dragged, cx);
        let spot = {
            let (vault, group, target) = (vault.clone(), group.to_owned(), target.clone());
            let (prev, next) = around;
            move |drag: &HostDrag, lower| {
                Self::host_spot(
                    drag,
                    lower,
                    &vault,
                    &group,
                    &target,
                    prev.as_deref(),
                    next.as_deref(),
                )
            }
        };
        Self::drop_spot_from(row, id, spot, cx)
            .on_drag(drag, {
                let view = view.clone();
                move |drag: &HostDrag, _, _window, cx| {
                    let dragging = Dragging::Host {
                        vault: drag.vault.clone(),
                        target: drag.target.clone(),
                        grouped: !drag.group.is_empty(),
                    };
                    view.update(cx, |this, _| {
                        this.dragging = Some(dragging);
                        this.drop_spot = None;
                    });
                    cx.new(|_| DragPreview(drag.title.clone()))
                }
            })
            .h(px(42.))
            .when(in_group, |this| this.pl(px(26.)))
            .child(self.icon_view(&vault, &host.icon, "server", px(20.), cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .child(
                        Label::new(SharedString::from(shorten(&title, ROW_TITLE_CHARS + 6)))
                            .text_sm()
                            .line_clamp(1)
                            .text_ellipsis(),
                    )
                    .child(
                        Label::new(SharedString::from(target))
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .line_clamp(1)
                            .text_ellipsis(),
                    ),
            )
            .on_click(
                cx.listener(move |this, _, _window, cx| this.open_saved(&vault, &open_target, cx)),
            )
            .context_menu(move |menu, _window, _cx| {
                let item = |label: Cow<'static, str>, icon: &'static str| {
                    PopupMenuItem::new(label).icon(Icon::empty().path(icon))
                };
                let files = {
                    let (view, vault, target) =
                        (view.clone(), menu_vault.clone(), menu_target.clone());
                    item(t!("rail.menu_files"), "icons/folder.svg").on_click(move |_, _window, cx| {
                        view.update(cx, |this, cx| {
                            let credentials = this.saved_credentials(&vault, &target);
                            this.open_files(&target, credentials, Some(vault.clone()), cx);
                        });
                    })
                };
                let edit = {
                    let (view, vault, target) =
                        (view.clone(), menu_vault.clone(), menu_target.clone());
                    item(t!("rail.menu_edit"), "icons/pencil.svg").on_click(move |_, window, cx| {
                        view.update(cx, |this, cx| this.edit(&vault, &target, window, cx));
                    })
                };
                let delete = {
                    let (view, vault, target) =
                        (view.clone(), menu_vault.clone(), menu_target.clone());
                    item(t!("rail.menu_delete"), "icons/delete.svg").on_click(move |_, _window, cx| {
                        view.update(cx, |this, cx| {
                            this.confirm_forget = Some((vault.clone(), target.clone()));
                            cx.notify();
                        });
                    })
                };
                menu.item(files)
                    .item(edit)
                    .item(PopupMenuItem::separator())
                    .item(delete)
            })
            .children(line)
            .into_any_element()
    }

    /// Confirmation of host deletion from the context menu.
    pub(super) fn forget_host_dialog(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (vault, target) = self.confirm_forget.clone()?;
        let theme = cx.theme().clone();

        Some(
            div()
                .absolute()
                .occlude()
                .top_0()
                .left_0()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui_kit::hsla(0., 0., 0., 0.5))
                .on_mouse_down(MouseButton::Left, |_, _, _| {})
                .child(
                    v_flex()
                        .w(px(420.))
                        .p_4()
                        .gap_3()
                        .rounded_lg()
                        .bg(theme.background)
                        .border_1()
                        .border_color(theme.danger)
                        .child(
                            Label::new(t!("rail.delete_host_title", target = target))
                                .font_semibold(),
                        )
                        .child(
                            Label::new(t!("rail.delete_host_body"))
                            .text_sm()
                            .text_color(theme.muted_foreground),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("host-delete-confirm")
                                        .danger()
                                        .label(t!("rail.delete"))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.confirm_forget = None;
                                            this.forget(&vault, &target, cx);
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("host-delete-cancel")
                                        .outline()
                                        .label(t!("rail.cancel"))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.confirm_forget = None;
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .into_any_element(),
        )
    }

    fn address_row(&self, query: &str, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        Self::rail_row("rail-address".into(), false, cx)
            .h(px(30.))
            .child(
                Icon::empty()
                    .path("icons/square-terminal.svg")
                    .small()
                    .text_color(theme.primary),
            )
            .child(
                div().flex_1().min_w(px(0.)).overflow_hidden().child(
                    Label::new(SharedString::from(format!("ssh {query}")))
                        .text_sm()
                        .line_clamp(1)
                        .text_ellipsis(),
                ),
            )
            .child(
                Label::new("Enter")
                    .text_xs()
                    .text_color(theme.muted_foreground),
            )
            .on_click(cx.listener(|this, _, _window, cx| this.quick_connect(cx)))
            .into_any_element()
    }

    fn locked_row(&self, ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let id = self.vaults[ix].id.clone();
        let (title, hint) = if self.vaults[ix].session.state().is_absent() {
            (t!("rail.no_vault_created"), t!("rail.create_vault"))
        } else {
            (t!("rail.vault_locked"), t!("rail.unlock"))
        };
        Self::rail_row(SharedString::from(format!("rail-locked-{id}")), false, cx)
            .h(px(42.))
            .child(
                Icon::empty()
                    .path("icons/lock.svg")
                    .small()
                    .text_color(theme.muted_foreground),
            )
            .child(
                v_flex().child(Label::new(title).text_sm()).child(
                    Label::new(hint)
                        .text_xs()
                        .text_color(theme.muted_foreground),
                ),
            )
            .on_click(
                cx.listener(move |this, _, window, cx| this.open_vault_screen(&id, window, cx)),
            )
            .into_any_element()
    }

    fn empty_row(&self, text: impl Into<SharedString>, cx: &App) -> AnyElement {
        div()
            .px_2()
            .h(px(28.))
            .flex()
            .items_center()
            .child(
                Label::new(text.into())
                    .text_xs()
                    .text_color(cx.theme().muted_foreground),
            )
            .into_any_element()
    }

    fn rail_footer(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let unlocked = self.any_unlocked();
        let nav = |id: &'static str, icon: Icon, tip: Cow<'static, str>, section: Section| {
            Button::new(id)
                .ghost()
                .small()
                .icon(icon)
                .tooltip(tip)
                .selected(self.showing_page && self.section == section)
                .on_click(cx.listener(move |this, _, _window, cx| this.go(section, cx)))
        };
        h_flex()
            .px_2()
            .py_2()
            .gap_1()
            .items_center()
            .border_t_1()
            .border_color(theme.border)
            .child(nav(
                "rail-keys",
                Icon::empty().path("icons/key-round.svg"),
                t!("rail.keys"),
                Section::Keys,
            ))
            .child(nav(
                "rail-proxies",
                Icon::empty().path("icons/route.svg"),
                t!("rail.proxies"),
                Section::Proxies,
            ))
            .child(nav(
                "rail-snippets",
                Icon::empty().path("icons/square-terminal.svg"),
                t!("rail.snippets"),
                Section::Snippets,
            ))
            .child(nav(
                "rail-settings",
                Icon::new(IconName::Settings),
                t!("rail.settings"),
                Section::Settings,
            ))
            .child(div().flex_grow_1())
            .child(
                Button::new("rail-vault")
                    .ghost()
                    .small()
                    .icon(
                        Icon::empty()
                            .path(if unlocked {
                                "icons/lock-open.svg"
                            } else {
                                "icons/lock.svg"
                            })
                            .text_color(if unlocked {
                                theme.success
                            } else {
                                theme.muted_foreground
                            }),
                    )
                    .tooltip(if unlocked {
                        t!("rail.lock_all")
                    } else {
                        t!("rail.unlock_vault")
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if unlocked {
                            this.lock_all(cx);
                        } else {
                            let id = this.current_id();
                            this.open_vault_screen(&id, window, cx);
                        }
                    })),
            )
            .into_any_element()
    }
}
