package burpsuite.eclauding;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Persists captured/generated requests and chat transcripts in the project. */
public final class EClaudingStore {
    private static final String CHILD = "eclauding";
    private static final String REQUESTS = "requests";
    private static final String META = "meta";
    private static final String CHAT_PREFIX = "chat.";
    private static final int MAX_REQUESTS = 500;

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    public static final class StoredEntry {
        private final HttpRequest request;
        private final String operationName;
        private final String operationType;
        private final String host;
        private final String path;
        private final String source;
        private final boolean generated;
        private final Set<String> addedVariables;
        private final long timestamp;

        StoredEntry(HttpRequest request, String operationName, String operationType, String host, String path,
                    String source, boolean generated, Set<String> addedVariables, long timestamp) {
            this.request = request;
            this.operationName = operationName;
            this.operationType = operationType;
            this.host = host;
            this.path = path;
            this.source = source;
            this.generated = generated;
            this.addedVariables = addedVariables;
            this.timestamp = timestamp;
        }

        public HttpRequest request() { return request; }
        public String operationName() { return operationName; }
        public String operationType() { return operationType; }
        public String host() { return host; }
        public String path() { return path; }
        public String source() { return source; }
        public boolean generated() { return generated; }
        public Set<String> addedVariables() { return addedVariables; }
        public long timestamp() { return timestamp; }
    }

    private final PersistedObject root;

    public EClaudingStore(PersistedObject extensionData) {
        PersistedObject child = extensionData.getChildObject(CHILD);
        if (child == null) {
            child = PersistedObject.persistedObject();
            extensionData.setChildObject(CHILD, child);
        }
        this.root = child;
    }

    public synchronized void saveRecords(Collection<OperationRecord> records) {
        List<StoredEntry> flat = new ArrayList<>();
        // Records are supplied newest-first. Reserve the newest entry of every
        // operation first, then fill the remaining slots round-robin. Without
        // that reservation, one operation with 500 entries could evict every
        // other operation from the project file.
        List<List<OperationEntry>> older = new ArrayList<>();
        List<OperationRecord> olderOwners = new ArrayList<>();
        for (OperationRecord record : records) {
            List<OperationEntry> entries = new ArrayList<>(record.entries());
            Collections.reverse(entries);
            if (entries.isEmpty()) continue;
            flat.add(stored(record, entries.remove(0)));
            older.add(entries);
            olderOwners.add(record);
        }
        boolean progress = true;
        while (flat.size() < MAX_REQUESTS && progress) {
            progress = false;
            for (int i = 0; i < older.size(); i++) {
                List<OperationEntry> entries = older.get(i);
                if (entries.isEmpty()) continue;
                flat.add(stored(olderOwners.get(i), entries.remove(0)));
                progress = true;
                if (flat.size() >= MAX_REQUESTS) break;
            }
        }
        if (flat.size() > MAX_REQUESTS) flat = new ArrayList<>(flat.subList(0, MAX_REQUESTS));

        PersistedList<HttpRequest> requests = PersistedList.persistedHttpRequestList();
        PersistedList<String> metadata = PersistedList.persistedStringList();
        for (StoredEntry entry : flat) {
            requests.add(entry.request());
            JsonObject meta = new JsonObject();
            meta.addProperty("operation", entry.operationName());
            meta.addProperty("type", entry.operationType());
            meta.addProperty("host", entry.host());
            meta.addProperty("path", entry.path());
            meta.addProperty("source", entry.source());
            meta.addProperty("generated", entry.generated());
            meta.addProperty("time", entry.timestamp());
            JsonArray added = new JsonArray();
            for (String name : entry.addedVariables()) added.add(name);
            meta.add("added", added);
            metadata.add(GSON.toJson(meta));
        }
        root.setHttpRequestList(REQUESTS, requests);
        root.setStringList(META, metadata);
    }

    private static StoredEntry stored(OperationRecord record, OperationEntry entry) {
        return new StoredEntry(entry.request(), record.operationName(), record.operationType(),
                record.host(), record.path(), entry.source(), entry.generated(),
                entry.addedVariables(), entry.timestamp());
    }

    public synchronized List<StoredEntry> loadRecords() {
        PersistedList<HttpRequest> requests = root.getHttpRequestList(REQUESTS);
        PersistedList<String> metadata = root.getStringList(META);
        if (requests == null || metadata == null) return List.of();
        int count = Math.min(requests.size(), metadata.size());
        List<StoredEntry> result = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            try {
                HttpRequest request = requests.get(i);
                JsonObject meta = JsonParser.parseString(metadata.get(i)).getAsJsonObject();
                Set<String> added = new LinkedHashSet<>();
                JsonElement addedJson = meta.get("added");
                if (addedJson != null && addedJson.isJsonArray()) {
                    for (JsonElement value : addedJson.getAsJsonArray()) added.add(value.getAsString());
                }
                result.add(new StoredEntry(
                        request,
                        string(meta, "operation", "anonymous"),
                        string(meta, "type", "query"),
                        string(meta, "host", ""),
                        string(meta, "path", ""),
                        string(meta, "source", "Persisted"),
                        meta.has("generated") && meta.get("generated").getAsBoolean(),
                        added,
                        meta.has("time") ? meta.get("time").getAsLong() : System.currentTimeMillis()
                ));
            } catch (RuntimeException ignored) {
                // Skip one corrupt record rather than losing the whole history.
            }
        }
        return result;
    }

    public synchronized void saveChat(ChatSession session) {
        JsonObject object = new JsonObject();
        object.addProperty("key", session.operationKey());
        object.addProperty("title", session.title());
        object.addProperty("updated", session.updatedAt());
        JsonArray messages = new JsonArray();
        for (ChatMessage message : session.messages()) {
            JsonObject item = new JsonObject();
            item.addProperty("role", message.role().name());
            item.addProperty("content", message.content());
            item.addProperty("time", message.timestamp());
            messages.add(item);
        }
        object.add("messages", messages);
        root.setString(CHAT_PREFIX + sha256(session.operationKey()), GSON.toJson(object));
    }

    public synchronized void deleteChat(String operationKey) {
        if (operationKey == null || operationKey.isBlank()) return;
        root.deleteString(CHAT_PREFIX + sha256(operationKey));
    }

    public synchronized Map<String, ChatSession> loadChats() {
        Map<String, ChatSession> sessions = new LinkedHashMap<>();
        for (String key : root.stringKeys()) {
            if (!key.startsWith(CHAT_PREFIX)) continue;
            try {
                JsonObject object = JsonParser.parseString(root.getString(key)).getAsJsonObject();
                String operationKey = string(object, "key", "");
                String title = string(object, "title", "Chat");
                if (operationKey.isBlank()) continue;
                ChatSession session = new ChatSession(operationKey, title);
                JsonElement messages = object.get("messages");
                if (messages != null && messages.isJsonArray()) {
                    for (JsonElement element : messages.getAsJsonArray()) {
                        JsonObject item = element.getAsJsonObject();
                        ChatMessage.Role role;
                        try {
                            role = ChatMessage.Role.valueOf(string(item, "role", "ASSISTANT"));
                        } catch (IllegalArgumentException e) {
                            role = ChatMessage.Role.ASSISTANT;
                        }
                        long time = item.has("time") ? item.get("time").getAsLong() : System.currentTimeMillis();
                        session.add(new ChatMessage(role, string(item, "content", ""), time));
                    }
                }
                sessions.put(operationKey, session);
            } catch (RuntimeException ignored) {
                // Ignore a corrupt chat record.
            }
        }
        return sessions;
    }

    private static String string(JsonObject object, String name, String fallback) {
        JsonElement value = object.get(name);
        return value == null || value.isJsonNull() ? fallback : value.getAsString();
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : hash) out.append(String.format("%02x", b));
            return out.toString();
        } catch (Exception e) {
            return Integer.toHexString(value.hashCode());
        }
    }
}