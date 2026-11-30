package burpsuite;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burpsuite.eclauding.ChatPanel;
import burpsuite.eclauding.EClaudingConfig;
import burpsuite.eclauding.EClaudingContextMenu;
import burpsuite.eclauding.EClaudingEngine;
import burpsuite.eclauding.EClaudingHttpHandler;
import burpsuite.eclauding.EClaudingStore;
import burpsuite.eclauding.GraphQLRequest;
import burpsuite.eclauding.EClaudingTab;
import burpsuite.eclauding.RequestResponseView;
import burpsuite.eclauding.SettingsPanel;
import burpsuite.eclauding.TableViewerSplit;
import burpsuite.xss.XssConfig;
import burpsuite.xss.XssScanner;
import burpsuite.xss.XssSettingsPanel;
import burpsuite.xss.XssTab;
import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.Locale;

import static burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse;
import static burp.api.montoya.http.message.params.HttpParameter.parameter;

public class GraphQLTracker implements BurpExtension {

    private MontoyaApi api;
    DateTimeFormatter dateTimeFormatter;
    static final String graphQLEndpoint = "graphQLEndpoint";
    static final String variablesParameter = "variablesParameter";
    static final String docIDParameter = "docIDParameter";
    static final String docIDParameterTwo = "docIDParameterTwo";
    static final String operationNamesParameter = "operationNamesParameter";
    static final String parameterType = "parameterType";
    HttpParameterType httpParameterType;
    private EClaudingEngine eClaudingEngine;
    private EClaudingTab eClaudingTab;
    private ChatPanel eClaudingChat;
    private SettingsPanel eClaudingSettings;
    private XssScanner xssScanner;
    private XssTab xssTab;
    private EClaudingConfig eClaudingConfig;
    private JTabbedPane suiteTabs;

    @Override
    public void initialize(MontoyaApi api) {

        this.dateTimeFormatter = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH);
        this.api = api;

        api.extension().setName("GraphQL Tracker");
        PersistedObject persist =  api.persistence().extensionData();
        PersistedList<String> UniquedocID = persist.getStringList("UniquedocID") != null
                ? persist.getStringList("UniquedocID")
                : PersistedList.persistedStringList();

        if (UniquedocID.isEmpty())
        {
            persist.setStringList("UniquedocID", UniquedocID);
        }

        String graphql = persist.getString(graphQLEndpoint);

        if (graphql == null) {
            graphql = "graphql";
        }

        persist.setString(graphQLEndpoint, graphql);
        String variables = persist.getString(variablesParameter);

        if (variables == null) {
            variables = "variables";
        }

        persist.setString(variablesParameter, variables);
        String docID = persist.getString(docIDParameter);

        if (docID == null) {
            docID = "doc_id";
        }

        persist.setString(docIDParameter, docID);
        String docIDTwo = persist.getString(docIDParameterTwo);

        if (docIDTwo == null) {
            docIDTwo = "client_doc_id";
        }
        persist.setString(docIDParameterTwo, docIDTwo);
        String operationNames = persist.getString(operationNamesParameter);
        if (operationNames == null) {
            operationNames = "fb_api_req_friendly_name";
        }
        persist.setString(operationNamesParameter, operationNames);
        String requestData = persist.getString(parameterType);

        if (requestData == null) {
            requestData = "BODY";
        }
        persist.setString(parameterType, requestData);

        // eClauding: a sub-tab of GraphQL that correlates every GraphQL
        // operation across all Burp traffic, synthesizes requests with newly
        // discovered parameters, and chats over the embedded MCP server.
        try {
            EClaudingConfig eClaudingConfig = new EClaudingConfig(api.persistence().preferences());
            this.eClaudingConfig = eClaudingConfig;
            EClaudingStore eClaudingStore = new EClaudingStore(api.persistence().extensionData());
            eClaudingEngine = new EClaudingEngine(api, eClaudingConfig, eClaudingStore, persist);
            eClaudingChat = new ChatPanel(api, eClaudingEngine);
            eClaudingSettings = new SettingsPanel(eClaudingEngine, eClaudingConfig, true);
            eClaudingTab = new EClaudingTab(api, eClaudingEngine,
                    record -> {
                        if (eClaudingChat != null) eClaudingChat.open(record);
                        if (suiteTabs != null) suiteTabs.setSelectedComponent(eClaudingChat);
                    },
                    records -> {
                        if (eClaudingChat != null) eClaudingChat.refreshRecords(records);
                    });
            api.userInterface().registerContextMenuItemsProvider(new EClaudingContextMenu(api, eClaudingEngine));
            api.extension().registerUnloadingHandler(() -> {
                if (eClaudingTab != null) eClaudingTab.shutdown();
                if (eClaudingSettings != null) eClaudingSettings.shutdown();
                if (xssScanner != null) xssScanner.shutdown();
            });
        } catch (RuntimeException e) {
            // A failure in the optional eClauding tab must not take down the
            // original Logger tab or Burp's HTTP pipeline.
            api.logging().logToError("eClauding initialization failed: "
                    + GraphQLRequest.redactSecrets(e.getMessage()));
            if (eClaudingTab != null) {
                eClaudingTab.shutdown();
            } else if (eClaudingEngine != null) {
                eClaudingEngine.shutdown();
            }
            if (eClaudingSettings != null) eClaudingSettings.shutdown();
            eClaudingEngine = null;
            eClaudingTab = null;
            eClaudingChat = null;
            eClaudingSettings = null;
        }

        // XSS: a passive reflection scanner over ALL Burp traffic with an
        // optional aggressive probe; findings are shown in the XSS tab.
        try {
            XssConfig xssConfig = new XssConfig(persist);
            xssScanner = new XssScanner(api, xssConfig, null);
            xssTab = new XssTab(api, xssScanner);
            xssScanner.setListener(xssTab::addFinding);
        } catch (RuntimeException e) {
            api.logging().logToError("XSS tab initialization failed: "
                    + GraphQLRequest.redactSecrets(e.getMessage()));
            xssScanner = null;
            xssTab = null;
        }

        MyTableModel table = new MyTableModel(persist,api);
        api.userInterface().registerSuiteTab("GraphQL", LoggerTab(table, persist, eClaudingTab));
        TableModelHandler loggerHandler = new TableModelHandler(table, persist, UniquedocID);
        // One registered handler feeds both tabs. Some Burp builds only invoke
        // the most recently registered handler, which would leave eClauding
        // empty while Logger keeps working.
        if (eClaudingEngine != null) {
            api.http().registerHttpHandler(new EClaudingHttpHandler(eClaudingEngine, loggerHandler, xssScanner));
        } else if (xssScanner != null) {
            api.http().registerHttpHandler(new EClaudingHttpHandler(null, loggerHandler, xssScanner));
        } else {
            api.http().registerHttpHandler(loggerHandler);
        }
        try {
            api.userInterface().registerHttpResponseEditorProvider(creationContext -> new MyProvidedHttpResponseEditor(api));
        } catch (RuntimeException e) {
            // Response editor providers are Pro-only. Keep the tracker and the
            // eClauding tab usable in editions that do not support them.
            api.logging().logToError("GraphQL Tracker response editor unavailable: " + e.getMessage());
        }
        // "Chat" tab beside the default request editor tabs: one DeepSeek
        // chat session per request, with the redacted current request/response
        // attachable to every turn.
        try {
            api.userInterface().registerHttpRequestEditorProvider(ChatRequestEditor.provider(eClaudingConfig));
        } catch (RuntimeException e) {
            api.logging().logToError("Chat request editor unavailable: " + e.getMessage());
        }
    }

    private Component LoggerTab(MyTableModel table, PersistedObject persist, Component eClaudingTab) {

        JTabbedPane graphQLGUI = new JTabbedPane();
        suiteTabs = graphQLGUI;
        // Shared by Logger and eClauding so the viewer style stays identical.
        RequestResponseView viewers = new RequestResponseView(api);
        JTable jTable = new JTable(table) {
            @Override
            public void changeSelection(int rowIndex, int columnIndex, boolean toggle, boolean extend) {
                super.changeSelection(rowIndex, columnIndex, toggle, extend);
                // Get the selected row data
                HttpResponseReceived responseReceived = table.get(convertRowIndexToModel(rowIndex));
                if (responseReceived == null) return;
                if (responseReceived.initiatingRequest().pathWithoutQuery().contains(persist.getString(graphQLEndpoint))) {

                    if(persist.getString(parameterType).equals("BODY")){
                        httpParameterType = HttpParameterType.BODY;
                    } else if (persist.getString(parameterType).equals("URL")) {
                        httpParameterType = HttpParameterType.URL;
                    } else if (persist.getString(parameterType).equals("JSON")){
                        httpParameterType = HttpParameterType.JSON;
                    }

                    if (responseReceived.initiatingRequest().hasParameter(persist.getString(variablesParameter), httpParameterType)){
                        HttpRequest modifiedRequest = responseReceived.initiatingRequest().withAddedParameters(parameter("query", responseReceived.initiatingRequest().parameterValue(persist.getString(variablesParameter), httpParameterType),httpParameterType));
                        HttpRequest remove = modifiedRequest.withRemovedParameters(parameter(persist.getString(variablesParameter),responseReceived.initiatingRequest().parameterValue(persist.getString(variablesParameter), httpParameterType),httpParameterType));
                        viewers.setRequest(remove);
                        viewers.setResponse(responseReceived);

                    } else {
                        viewers.setRequest(responseReceived.initiatingRequest());
                        viewers.setResponse(responseReceived);
                    }
                } else {
                    viewers.setRequest(responseReceived.initiatingRequest());
                    viewers.setResponse(responseReceived);
                }
            }
        };

        jTable.setRowHeight(30);
        jTable.setFillsViewportHeight(true);
        jTable.getTableHeader().setReorderingAllowed(false);
        jTable.setAutoCreateRowSorter(true);
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(table);
        jTable.setRowSorter(sorter);
        sorter.setComparator(0, new Comparator<Integer>() {
            @Override
            public int compare(Integer o1, Integer o2) {
                return o1.compareTo(o2); // Compare as integers
            }
        });

        jTable.getRowSorter().toggleSortOrder(0);
        DefaultTableCellRenderer centerRenderer = new DefaultTableCellRenderer();
        centerRenderer.setHorizontalAlignment(SwingConstants.CENTER);
        jTable.getColumnModel().getColumn(0).setCellRenderer(centerRenderer);
        jTable.getColumnModel().getColumn(4).setCellRenderer(centerRenderer);

        TableColumn ID = jTable.getColumnModel().getColumn(0);
        ID.setMinWidth(50);
        ID.setMaxWidth(100);
        TableColumn Host = jTable.getColumnModel().getColumn(1);
        Host.setMinWidth(250);
        Host.setMaxWidth(300);
        TableColumn Path = jTable.getColumnModel().getColumn(2);
        Path.setMinWidth(200);
        Path.setMaxWidth(250);
        TableColumn docID = jTable.getColumnModel().getColumn(4);
        docID.setMinWidth(350);
        docID.setMaxWidth(400);

        jTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);

        // Create the context menu
        JPopupMenu popupMenu = new JPopupMenu();

        // Second menu item: Send to Repeater
        JMenuItem sendToRepeaterMenuItem = new JMenuItem("Send to Repeater");
        popupMenu.add(sendToRepeaterMenuItem);

        // First menu item: Send to Intruder
        JMenuItem sendToIntruderMenuItem = new JMenuItem("Send to Intruder");
        popupMenu.add(sendToIntruderMenuItem);

        // Third menu item: Send to Organizer
        JMenuItem sendToOrganizerMenuItem = new JMenuItem("Send to Organizer");
        popupMenu.add(sendToOrganizerMenuItem);

        JMenuItem sendToEClaudingMenuItem = new JMenuItem("Send to eClauding");
        popupMenu.add(sendToEClaudingMenuItem);

        // Add action listener for "Send to Repeater"
        Action sendToRepeaterAction = new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                int[] selectedRows = jTable.getSelectedRows();
                for (int selectedRow : selectedRows) {
                    HttpResponseReceived responseReceived = table.get(jTable.convertRowIndexToModel(selectedRow));
                    if (responseReceived == null) continue;
                    if (responseReceived.initiatingRequest().pathWithoutQuery().contains(persist.getString(graphQLEndpoint))) {
                        if(persist.getString(parameterType).equals("BODY")){
                            httpParameterType = HttpParameterType.BODY;
                        } else if (persist.getString(parameterType).equals("URL")) {
                            httpParameterType = HttpParameterType.URL;
                        } else if (persist.getString(parameterType).equals("JSON")){
                            httpParameterType = HttpParameterType.JSON;
                        }
                        if (responseReceived.initiatingRequest().hasParameter(persist.getString(variablesParameter), httpParameterType)){
                            HttpRequest modifiedRequest = responseReceived.initiatingRequest().withAddedParameters(parameter("query", responseReceived.initiatingRequest().parameterValue(persist.getString(variablesParameter), httpParameterType),httpParameterType));
                            HttpRequest remove = modifiedRequest.withRemovedParameters(parameter(persist.getString(variablesParameter),responseReceived.initiatingRequest().parameterValue(persist.getString(variablesParameter), httpParameterType),httpParameterType));

                            api.repeater().sendToRepeater(remove, String.valueOf(jTable.convertRowIndexToModel(selectedRow) + 1));

                        }
                    } else {
                        api.repeater().sendToRepeater(responseReceived.initiatingRequest(),dateTimeFormatter.format(LocalDateTime.now()));
                    }
                }
            }
        };

        // Add action listener for "Send to Intruder"
        Action sendToIntruderAction = new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                int[] selectedRows = jTable.getSelectedRows();
                for (int selectedRow : selectedRows) {
                    HttpResponseReceived responseReceived = table.get(jTable.convertRowIndexToModel(selectedRow));
                    if (responseReceived == null) continue;
                    api.intruder().sendToIntruder(responseReceived.initiatingRequest());
                }
            }
        };

        Action sendToOrganizerAction = new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                int[] selectedRows = jTable.getSelectedRows();
                for (int selectedRow : selectedRows) {
                    int modelRow = jTable.convertRowIndexToModel(selectedRow);
                    // Send the request/response pair to the Organize
                    HttpResponseReceived responseReceived = table.get(jTable.convertRowIndexToModel(selectedRow));
                    if (responseReceived == null) continue;
                    if (responseReceived.initiatingRequest().pathWithoutQuery().contains(persist.getString(graphQLEndpoint))) {
                        if(persist.getString(parameterType).equals("BODY")){
                            httpParameterType = HttpParameterType.BODY;
                        } else if (persist.getString(parameterType).equals("URL")) {
                            httpParameterType = HttpParameterType.URL;
                        } else if (persist.getString(parameterType).equals("JSON")){
                            httpParameterType = HttpParameterType.JSON;
                        }
                        if (responseReceived.initiatingRequest().hasParameter(persist.getString(variablesParameter), httpParameterType)){
                            HttpRequest modifiedRequest = responseReceived.initiatingRequest().withAddedParameters(parameter("query", responseReceived.initiatingRequest().parameterValue(persist.getString(variablesParameter), httpParameterType),httpParameterType));
                            HttpRequest remove = modifiedRequest.withRemovedParameters(parameter(persist.getString(variablesParameter),responseReceived.initiatingRequest().parameterValue(persist.getString(variablesParameter), httpParameterType),httpParameterType));
                            api.organizer().sendToOrganizer(httpRequestResponse(remove, responseReceived));
                        }
                    } else {
                        api.organizer().sendToOrganizer(httpRequestResponse(responseReceived.initiatingRequest(), responseReceived));
                    }
                }
            }
        };

        Action sendToEClaudingAction = new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                if (eClaudingEngine == null) return;
                int[] selectedRows = jTable.getSelectedRows();
                for (int selectedRow : selectedRows) {
                    HttpResponseReceived responseReceived = table.get(jTable.convertRowIndexToModel(selectedRow));
                    if (responseReceived == null) continue;
                    eClaudingEngine.sendToEClauding(responseReceived.initiatingRequest(), responseReceived, "GraphQL Tracker");
                }
            }
        };

        sendToRepeaterMenuItem.addActionListener(sendToRepeaterAction);
        sendToIntruderMenuItem.addActionListener(sendToIntruderAction);
        sendToOrganizerMenuItem.addActionListener(sendToOrganizerAction);
        sendToEClaudingMenuItem.addActionListener(sendToEClaudingAction);
        // Attach the context menu to the table
        jTable.setComponentPopupMenu(popupMenu);

        // Bind "Ctrl + R" to sendToRepeaterAction (if not already done)
        KeyStroke repeaterKeyStroke = KeyStroke.getKeyStroke(KeyEvent.VK_R, InputEvent.CTRL_DOWN_MASK);
        jTable.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(repeaterKeyStroke, "sendToRepeater");
        jTable.getActionMap().put("sendToRepeater", sendToRepeaterAction);
        // Bind "Ctrl + I" to sendToIntruderAction
        KeyStroke intruderKeyStroke = KeyStroke.getKeyStroke(KeyEvent.VK_I, InputEvent.CTRL_DOWN_MASK);
        jTable.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(intruderKeyStroke, "sendToIntruder");
        jTable.getActionMap().put("sendToIntruder", sendToIntruderAction);

        KeyStroke organizerKeyStroke = KeyStroke.getKeyStroke(KeyEvent.VK_O, InputEvent.CTRL_DOWN_MASK);
        jTable.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(organizerKeyStroke, "sendToOrganizer");
        jTable.getActionMap().put("sendToOrganizer", sendToOrganizerAction);

        KeyStroke eClaudingKeyStroke = KeyStroke.getKeyStroke(KeyEvent.VK_E, InputEvent.CTRL_DOWN_MASK);
        jTable.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(eClaudingKeyStroke, "sendToEClauding");
        jTable.getActionMap().put("sendToEClauding", sendToEClaudingAction);

        JScrollPane scrollPane = new JScrollPane(jTable);
        TableViewerSplit splitPane = new TableViewerSplit(scrollPane, viewers);
        // Theme the Logger tab exactly like the eClauding tab so both
        // Request/Response viewers render identically.
        api.userInterface().applyThemeToComponent(splitPane);
        graphQLGUI.addTab("Logger", splitPane);
        if (eClaudingTab != null) graphQLGUI.addTab("eClauding", eClaudingTab);
        if (xssTab != null) graphQLGUI.addTab("XSS", xssTab);
        if (eClaudingChat != null) graphQLGUI.addTab("Chat", eClaudingChat);
        Component xssSettings = xssTab == null ? null : new XssSettingsPanel(persist);
        Component settingsComponent = new Settings(persist, eClaudingSettings, xssSettings);
        // Theme the Settings tab like the rest of the suite so its sub-tabs
        // match the parent tab style.
        api.userInterface().applyThemeToComponent(settingsComponent);
        graphQLGUI.addTab("Settings", settingsComponent);
        return graphQLGUI;
    }


}
