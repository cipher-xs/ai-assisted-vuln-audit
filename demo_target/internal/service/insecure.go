// Go 高危调用样例 —— 对应 prescreen_rules.yaml 里的 Go 强/弱/上下文依赖 sink
// 故意写的不安全代码，用于验证预筛规则覆盖 Go 语言

package main

import (
	"database/sql"
	"exec"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"os/exec"
	"syscall"
)

// --- command_injection (强 sink S07) ---
// 故意拼接用户输入到命令里
func RunCommand(userInput string) (string, error) {
	// exec.Command 带用户可控参数
	cmd := exec.Command("bash", "-c", "grep "+userInput)
	out, err := cmd.Output()
	return string(out), err
}

// --- command_injection (强 sink S07) ---
// 直接 syscall.Exec 替换当前进程
func ReplaceProcess(cmd string) error {
	return syscall.Exec(cmd, []string{cmd, "--flag"}, os.Environ())
}

// --- sql_injection (弱 sink W05) ---
// 故意拼接 SQL
func GetUser(db *sql.DB, name string) (*User, error) {
	query := "SELECT * FROM users WHERE name='" + name + "'"
	row := db.QueryRow(query)
	// ... 扫描结果
	_ = row
	return nil, nil
}

// --- path_traversal (上下文依赖 C06) ---
// 文件路径由用户控制
func ReadFile(userPath string) ([]byte, error) {
	return ioutil.ReadFile(userPath)
}

// --- path_traversal (上下文依赖 C06) ---
func OpenConfig(dir string) (*os.File, error) {
	path := dir + "/config.yaml"
	return os.Open(path)
}

// --- path_traversal / 任意文件删除 (上下文依赖 C04/C06) ---
func DeleteUserFile(filename string) error {
	return os.Remove("/uploads/" + filename)
}

// --- ssrf (弱 sink W03 的 Go 对应，上下文依赖 C08) ---
// 用户可控 URL 传给 http.Get
func FetchExternal(userURL string) (*http.Response, error) {
	return http.Get(userURL)
}

// --- weak_transport (弱 sink W02) ---
// 明文 http:// URL
func CallLegacyAPI() error {
	resp, err := http.Get("http://legacy-api.internal/data")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// --- 安全调用对比（白名单 N04：json.Unmarshal 是安全的）---
func ParseJSON(data []byte) (*Result, error) {
	var r Result
	err := json.Unmarshal(data, &r) // 安全，Go json 反序列化不执行代码
	return &r, err
}

// --- 安全调用对比（白名单 N01/N02 不应被拦截）---
// exec.Command + 列表形式 shell=False 是安全的
func SafeRun(path string) error {
	cmd := exec.Command(path, "--version")
	cmd.Stdout = os.Stdout
	return cmd.Run()
}
