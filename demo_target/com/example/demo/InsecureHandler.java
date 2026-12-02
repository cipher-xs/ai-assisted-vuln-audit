package com.example.demo;

import java.io.*;
import java.net.*;
import java.sql.*;
import java.util.HashMap;
import java.util.Map;

/**
 * Java 高危调用样例 —— 对应 prescreen_rules.yaml 里的 Java 强/弱/上下文依赖 sink
 * 故意写的不安全代码，用于验证预筛规则覆盖 Java 语言
 */
public class InsecureHandler {

    // --- command_injection (强 sink S06) ---
    // 直接 Runtime.exec 用户可控命令
    public Process runCommand(String userInput) throws Exception {
        Runtime rt = Runtime.getRuntime();
        return rt.exec("grep " + userInput);
    }

    // --- command_injection (强 sink S06) ---
    // ProcessBuilder 带用户可控参数
    public String runProcessBuilder(String cmd, String arg) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd, arg);
        Process p = pb.start();
        return new String(p.getInputStream().readAllBytes());
    }

    // --- insecure_deserialization (强 sink S08) ---
    // 直接反序列化不可信输入
    public Object deserialize(byte[] bytes) throws Exception {
        ByteArrayInputStream bis = new ByteArrayInputStream(bytes);
        ObjectInputStream ois = new ObjectInputStream(bis);
        return ois.readObject();  // 触发 readObject 钩子执行任意代码
    }

    // --- insecure_deserialization (强 sink S08) ---
    // XMLDecoder 反序列化（历史 CVE-2017-10271）
    public Object xmlDecode(InputStream xml) throws Exception {
        XMLDecoder decoder = new XMLDecoder(xml);
        Object result = decoder.readObject();
        decoder.close();
        return result;
    }

    // --- sql_injection (弱 sink W06) ---
    // Statement + 字符串拼接 = 经典 SQL 注入
    public Map<String, Object> getUser(Connection conn, String username) throws Exception {
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM users WHERE name='" + username + "'";
        ResultSet rs = stmt.executeQuery(sql);
        // ... 扫描
        return new HashMap<>();
    }

    // --- sql_injection (弱 sink W06) ---
    // PreparedStatement 本身是安全的，但参数仍被拼接
    public void batchInsert(Connection conn, String[] values) throws Exception {
        PreparedStatement ps = conn.prepareStatement(
            "INSERT INTO data (val) VALUES ('" + values[0] + "')"  // 错误：即使 PreparedStatement，字符串拼接仍然注入
        );
        ps.executeUpdate();
    }

    // --- ssrf (弱 sink 对应 Python W03，Java 没有单独一条但被 http:// 或 URL 构造命中) ---
    // 用户可控 URL 传给 HttpURLConnection
    public String fetchURL(String userUrl) throws Exception {
        URL url = new URL(userUrl);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        return new String(conn.getInputStream().readAllBytes());
    }

    // --- weak_transport (弱 sink W02) ---
    // 明文 http:// URL
    public void callLegacyAPI() throws Exception {
        URL url = new URL("http://legacy-api.internal/ping");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.connect();
    }

    // --- path_traversal (上下文依赖 C07) ---
    // 文件路径由用户控制
    public byte[] readFile(String userPath) throws Exception {
        FileInputStream fis = new FileInputStream(userPath);
        return fis.readAllBytes();
    }

    // --- path_traversal (上下文依赖 C07) ---
    public File downloadTo(String baseDir, String filename) {
        Paths.get(baseDir, filename);  // 路径拼接
        return new File(baseDir + "/" + filename);
    }

    // --- hardcoded_secret (context_sink 没列这个但强加密弱加密词表没覆盖 Java) ---
    // 故意硬编码数据库密码
    private static final String DB_PASSWORD = "admin123";
    private static final String API_KEY = "sk_live_51QHc...";
    public Connection getConnection() throws Exception {
        return DriverManager.getConnection(
            "jdbc:mysql://localhost/users", "admin", DB_PASSWORD
        );
    }

    // --- 安全调用对比（白名单 N04：Java 的 JSONObject/Jackson 反序列化是安全的）---
    // Jackson ObjectMapper 不执行代码
    // ObjectMapper mapper = new ObjectMapper();
    // User u = mapper.readValue(bytes, User.class);  // 安全！
}
