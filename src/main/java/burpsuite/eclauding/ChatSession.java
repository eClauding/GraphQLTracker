package burpsuite.eclauding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class ChatSession {
    private static final int MAX_MESSAGES = 240;

    private final String operationKey;
    private final String title;
    private final List<ChatMessage> messages = new ArrayList<>();
    private volatile boolean busy;
    private volatile boolean deleted;
    private volatile long updatedAt = System.currentTimeMillis();

    public ChatSession(String operationKey, String title) {
        this.operationKey = operationKey;
        this.title = title;
    }

    public String operationKey() { return operationKey; }
    public String title() { return title; }

    public synchronized void add(ChatMessage message) {
        if (deleted) return;
        messages.add(message);
        while (messages.size() > MAX_MESSAGES) messages.remove(0);
        updatedAt = System.currentTimeMillis();
    }

    public synchronized List<ChatMessage> messages() {
        return Collections.unmodifiableList(new ArrayList<>(messages));
    }

    public synchronized int size() { return messages.size(); }
    public synchronized void clear() { messages.clear(); updatedAt = System.currentTimeMillis(); }
    public boolean busy() { return busy; }
    public void setBusy(boolean busy) { this.busy = busy; }
    public boolean deleted() { return deleted; }
    public synchronized void markDeleted() { deleted = true; }
    public long updatedAt() { return updatedAt; }
}