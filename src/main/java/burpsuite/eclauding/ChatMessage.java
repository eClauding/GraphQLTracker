package burpsuite.eclauding;

public final class ChatMessage {
    public enum Role { USER, ASSISTANT, TOOL, ERROR, SYSTEM }

    private final Role role;
    private final String content;
    private final long timestamp;

    public ChatMessage(Role role, String content, long timestamp) {
        this.role = role;
        this.content = content == null ? "" : content;
        this.timestamp = timestamp;
    }

    public static ChatMessage user(String content) { return new ChatMessage(Role.USER, content, System.currentTimeMillis()); }
    public static ChatMessage assistant(String content) { return new ChatMessage(Role.ASSISTANT, content, System.currentTimeMillis()); }
    public static ChatMessage tool(String content) { return new ChatMessage(Role.TOOL, content, System.currentTimeMillis()); }
    public static ChatMessage error(String content) { return new ChatMessage(Role.ERROR, content, System.currentTimeMillis()); }

    public Role role() { return role; }
    public String content() { return content; }
    public long timestamp() { return timestamp; }
}