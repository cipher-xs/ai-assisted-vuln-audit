package com.example.demo;

import java.io.*;
import java.net.*;
import java.sql.*;
import java.util.HashMap;
import java.util.Map;

/**
 * Java 服务层示例：命令执行、反序列化、数据库与文件读写
 * （虚构的遗留代码，用于演示切片与规则覆盖）
 */
public class InsecureHandler {

    // 执行系统命令
    // 由调用方传入命令参数
    public Process runCommand(String userInput) throws Exception {
        Runtime rt = Runtime.getRuntime();
        return rt.exec("grep " + userInput);
    }

    // 启动外部进程
    // 由调用方传入可执行文件与参数
    public String runProcessBuilder(String cmd, String arg) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd, arg);
        Process p = pb.start();
        return new String(p.getInputStream().readAllBytes());
    }

    // 对象反序列化
    // 从字节流还原对象
    public Object deserialize(byte[] bytes) throws Exception {
        ByteArrayInputStream bis = new ByteArrayInputStream(bytes);
        ObjectInputStream ois = new ObjectInputStream(bis);
        return ois.readObject();
    }

    // XML 反序列化
    // 从 XML 流还原对象
    public Object xmlDecode(InputStream xml) throws Exception {
        XMLDecoder decoder = new XMLDecoder(xml);
        Object result = decoder.readObject();
        decoder.close();
        return result;
    }

    // 用户查询
    // 按用户名查询
    public Map<String, Object> getUser(Connection conn, String username) throws Exception {
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM users WHERE name='" + username + "'";
        ResultSet rs = stmt.executeQuery(sql);
        // ... 扫描
        return new HashMap<>();
    }

    // 批量写入
    // 按列值插入
    public void batchInsert(Connection conn, String[] values) throws Exception {
        PreparedStatement ps = conn.prepareStatement(
            "INSERT INTO data (val) VALUES ('" + values[0] + "')"
        );
        ps.executeUpdate();
    }

    // 拉取外部接口
    // 目标地址由调用方指定
    public String fetchURL(String userUrl) throws Exception {
        URL url = new URL(userUrl);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        return new String(conn.getInputStream().readAllBytes());
    }

    // 调用遗留接口
    // 内网遗留服务地址
    public void callLegacyAPI() throws Exception {
        URL url = new URL("http://legacy-api.internal/ping");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.connect();
    }

    // 读取本地文件
    // 路径由调用方提供
    public byte[] readFile(String userPath) throws Exception {
        FileInputStream fis = new FileInputStream(userPath);
        return fis.readAllBytes();
    }

    // 下载到目录
    public File downloadTo(String baseDir, String filename) {
        Paths.get(baseDir, filename);
        return new File(baseDir + "/" + filename);
    }

    // 数据库凭据
    // 连接参数
    private static final String DB_PASSWORD = "admin123";
    private static final String API_KEY = "sk_live_51QHc...";
    public Connection getConnection() throws Exception {
        return DriverManager.getConnection(
            "jdbc:mysql://localhost/users", "admin", DB_PASSWORD
        );
    }

    // 请求体解析辅助（未启用）
    // 使用 ObjectMapper 读取 JSON
    // ObjectMapper mapper = new ObjectMapper();
    // User u = mapper.readValue(bytes, User.class);
}
