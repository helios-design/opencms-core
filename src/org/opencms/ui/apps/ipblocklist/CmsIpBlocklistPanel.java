/*
 * This library is part of OpenCms -
 * the Open Source Content Management System
 *
 * Copyright (c) Alkacon Software GmbH & Co. KG (https://www.alkacon.com)
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * For further information about Alkacon Software, please see the
 * company website: https://www.alkacon.com
 *
 * For further information about OpenCms, please see the
 * project website: https://www.opencms.org
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

package org.opencms.ui.apps.ipblocklist;

import org.opencms.main.CmsException;
import org.opencms.main.CmsLog;
import org.opencms.security.CmsHeliosSecurity;
import org.opencms.security.CmsIpBlocklist;
import org.opencms.security.CmsIpBlocklist.Rule;
import org.opencms.security.CmsRoleViolationException;
import org.opencms.ui.A_CmsUI;
import org.opencms.ui.components.OpenCmsTheme;
import org.opencms.util.CmsUUID;

import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

import com.vaadin.shared.ui.ValueChangeMode;
import com.vaadin.ui.Button;
import com.vaadin.ui.CheckBox;
import com.vaadin.ui.ComboBox;
import com.vaadin.ui.DateTimeField;
import com.vaadin.ui.Grid;
import com.vaadin.ui.HorizontalLayout;
import com.vaadin.ui.Label;
import com.vaadin.ui.Notification;
import com.vaadin.ui.TextField;
import com.vaadin.ui.UI;
import com.vaadin.ui.VerticalLayout;
import com.vaadin.ui.Window;

/** Blocklist editor. Every operation uses the current Workplace security context. */
final class CmsIpBlocklistPanel extends VerticalLayout {

    @FunctionalInterface
    private interface Action {

        void run() throws CmsException, SQLException;
    }

    private final Grid<Rule> grid = new Grid<>();
    private final TextField filter = new TextField();
    private final ComboBox<String> status = new ComboBox<>();
    private final Label summary = new Label();
    private final Label details = new Label();

    CmsIpBlocklistPanel() {

        setSizeFull();
        setMargin(true);
        setSpacing(true);
        if (!service().enabled()) {
            addComponent(new Label("IP blocklist enforcement is disabled in opencms-system.xml."));
            return;
        }
        Button add = new Button("Add network", e -> run(() -> edit(null)));
        add.addStyleName(OpenCmsTheme.BUTTON_BLUE);
        Button edit = new Button("Edit", e -> run(() -> edit(selected())));
        Button delete = new Button("Delete", e -> run(() -> delete(selected())));
        edit.setEnabled(false);
        delete.setEnabled(false);
        filter.setPlaceholder("Search address or reason");
        filter.setValueChangeMode(ValueChangeMode.LAZY);
        filter.addValueChangeListener(e -> refresh(false));
        status.setItems("All", "Active", "Disabled", "Expired");
        status.setEmptySelectionAllowed(false);
        status.setValue("All");
        status.addValueChangeListener(e -> refresh(false));
        Button test = new Button("Test IP address", e -> run(this::test));
        Button reload = new Button("Refresh", e -> refresh(true));
        HorizontalLayout tools = new HorizontalLayout(add, edit, delete, filter, status, test, reload);
        tools.setWidth("100%");
        tools.setExpandRatio(filter, 1);
        filter.setWidth("100%");
        status.setWidth("130px");
        grid.setSizeFull();
        grid.addColumn(Rule::network).setCaption("IP address / CIDR").setExpandRatio(3);
        grid.addColumn(CmsIpBlocklistPanel::state).setCaption("Status").setWidth(115);
        grid.addColumn(r -> date(r.expires())).setCaption("Expires (UTC)").setWidth(180);
        grid.addColumn(Rule::reason).setCaption("Reason").setExpandRatio(4);
        grid.addSelectionListener(event -> {
            Rule rule = event.getFirstSelectedItem().orElse(null);
            edit.setEnabled(rule != null);
            delete.setEnabled(rule != null);
            details.setValue("");
            if (rule != null) {
                run(() -> {
                    verify();
                    details.setValue(
                        "Created "
                            + date(rule.created())
                            + " UTC by "
                            + actor(rule.creator())
                            + "  ·  Modified "
                            + date(rule.modified())
                            + " UTC by "
                            + actor(rule.editor()));
                });
            }
        });
        addComponents(
            new Label("Restrictions apply to password sign-in and recovery. Public pages remain available."),
            tools,
            grid,
            summary,
            details);
        setExpandRatio(grid, 1);
        refresh(false);
    }

    private static CmsIpBlocklist service() {

        return CmsHeliosSecurity.get().blocklist();
    }

    private static String actor(String id) {

        if (CmsIpBlocklist.AUTOMATIC_ACTOR.equals(id)) {
            return "Helios (automatic)";
        }

        try {
            return A_CmsUI.getCmsObject().readUser(new CmsUUID(id)).getName();
        } catch (CmsException e) {
            return id;
        }
    }

    private static String state(Rule rule) {

        return !rule.enabled() ? "Disabled" : rule.active(System.currentTimeMillis()) ? "Active" : "Expired";
    }

    private static String date(long millis) {

        return millis == 0
        ? "Never"
        : DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm").withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(millis));
    }

    private static Window dialog(String title, VerticalLayout content) {

        Window window = new Window(title, content);
        window.setModal(true);
        window.setWidth("490px");
        window.center();
        UI.getCurrent().addWindow(window);
        return window;
    }

    private void verify() throws CmsRoleViolationException {

        service().list(A_CmsUI.getCmsObject(), false);
    }

    private Rule selected() {

        return grid.asSingleSelect().getOptionalValue().orElseThrow(() -> new IllegalStateException("Select a rule."));
    }

    private void refresh(boolean force) {

        run(() -> {
            var entries = service().list(A_CmsUI.getCmsObject(), force);
            String query = filter.getValue().strip().toLowerCase(Locale.ROOT);
            List<Rule> visible = entries.stream().filter(
                r -> status.getValue().equals("All") || status.getValue().equals(state(r))).filter(
                    r -> (r.network() + " " + r.reason()).toLowerCase(Locale.ROOT).contains(query)).toList();
            grid.deselectAll();
            grid.setItems(visible);
            summary.setValue(
                "Showing "
                    + visible.size()
                    + " of "
                    + entries.size()
                    + " rules  ·  "
                    + entries.stream().filter(r -> r.active(System.currentTimeMillis())).count()
                    + " active");
        });
    }

    private void edit(Rule rule) throws CmsRoleViolationException {

        verify();
        TextField network = new TextField("IPv4 or IPv6 address / CIDR");
        network.setWidth("100%");
        network.setPlaceholder("192.0.2.0/24");
        network.setMaxLength(64);
        TextField reason = new TextField("Reason");
        reason.setWidth("100%");
        reason.setMaxLength(500);
        CheckBox enabled = new CheckBox("Enabled", rule == null || rule.enabled());
        DateTimeField until = new DateTimeField("Expires (UTC)");
        until.setWidth("100%");
        until.setDateFormat("yyyy-MM-dd HH:mm");
        ComboBox<String> duration = new ComboBox<>("Duration");
        duration.setItems("Permanent", "1 hour", "24 hours", "7 days", "30 days", "Custom");
        duration.setEmptySelectionAllowed(false);
        duration.setWidth("100%");
        boolean custom = rule != null && rule.expires() != 0;
        duration.setValue(custom ? "Custom" : "Permanent");
        until.setVisible(custom);
        duration.addValueChangeListener(e -> until.setVisible("Custom".equals(e.getValue())));
        CheckBox confirm = new CheckBox();
        Label preview = new Label();
        confirm.setVisible(false);
        network.addValueChangeListener(e -> {
            confirm.setValue(false);
            try {
                String range = CmsIpBlocklist.normalized(e.getValue());
                preview.setValue("Applies to " + range);
                confirm.setVisible(CmsIpBlocklist.broad(e.getValue()));
                confirm.setCaption("Confirm blocking this large network");
            } catch (IllegalArgumentException ignored) {
                preview.setValue("");
                confirm.setVisible(false);
            }
        });
        if (rule != null) {
            network.setValue(rule.network());
            reason.setValue(rule.reason());
            if (custom) {
                until.setValue(LocalDateTime.ofInstant(Instant.ofEpochMilli(rule.expires()), ZoneOffset.UTC));
            }
        }
        VerticalLayout form = new VerticalLayout(network, preview, reason, duration, until, enabled, confirm);
        Window window = dialog(rule == null ? "Add network" : "Edit network", form);
        Button save = new Button("Save", e -> run(() -> {
            long now = System.currentTimeMillis();
            long expires = switch (duration.getValue()) {
                case "Permanent" -> 0L;
                case "1 hour" -> now + 3600000L;
                case "24 hours" -> now + 86400000L;
                case "7 days" -> now + 7 * 86400000L;
                case "30 days" -> now + 30 * 86400000L;
                default -> {
                    if (until.getValue() == null) {
                        throw new IllegalArgumentException("Select a date and time in UTC.");
                    }
                    yield until.getValue().toInstant(ZoneOffset.UTC).toEpochMilli();
                }
            };
            service().save(
                A_CmsUI.getCmsObject(),
                rule,
                network.getValue(),
                reason.getValue(),
                enabled.getValue(),
                expires,
                confirm.getValue());
            window.close();
            refresh(false);
        }));
        save.addStyleName(OpenCmsTheme.BUTTON_BLUE);
        form.addComponent(new HorizontalLayout(new Button("Cancel", e -> window.close()), save));
    }

    private void delete(Rule rule) throws CmsRoleViolationException {

        verify();
        VerticalLayout content = new VerticalLayout(new Label("Delete the rule for " + rule.network() + "?"));
        Window window = dialog("Delete network", content);
        Button remove = new Button("Delete", e -> run(() -> {
            service().delete(A_CmsUI.getCmsObject(), rule);
            window.close();
            refresh(false);
        }));
        remove.addStyleName(OpenCmsTheme.BUTTON_RED);
        content.addComponent(new HorizontalLayout(new Button("Cancel", e -> window.close()), remove));
    }

    private void test() throws CmsRoleViolationException {

        verify();
        TextField address = new TextField("IP address");
        address.setWidth("100%");
        Label result = new Label();
        VerticalLayout content = new VerticalLayout(address, result);
        Window window = dialog("Test IP address", content);
        Button check = new Button("Test", e -> run(() -> {
            result.setValue("");
            var matches = service().test(A_CmsUI.getCmsObject(), address.getValue());
            result.setValue(
                matches.isEmpty()
                ? "No active blocklist rule matches."
                : "Blocked by " + matches.stream().map(Rule::network).collect(Collectors.joining(", ")));
        }));
        content.addComponent(new HorizontalLayout(check, new Button("Close", e -> window.close())));
    }

    private void run(Action action) {

        try {
            action.run();
        } catch (CmsException e) {
            grid.setItems(List.of());
            Notification.show("Access denied. Sign in again as a root administrator.", Notification.Type.ERROR_MESSAGE);
        } catch (IllegalArgumentException | IllegalStateException e) {
            Notification.show(e.getMessage(), Notification.Type.WARNING_MESSAGE);
        } catch (SQLException e) {
            CmsLog.getLog(CmsIpBlocklistPanel.class).error("Could not update IP blocklist.", e);
            Notification.show(
                "Update failed. Refresh the list and check for duplicates.",
                Notification.Type.ERROR_MESSAGE);
        }
    }
}
