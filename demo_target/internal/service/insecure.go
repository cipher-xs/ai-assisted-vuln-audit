// Service 层示例：命令执行、查询、文件读写与外部请求
// （虚构的遗留服务代码，用于演示切片与规则覆盖）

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

// 按环境变量执行外部工具
// 由调用方传入工具参数
func RunCommand(userInput string) (string, error) {
// 通过 shell 执行组合命令
	cmd := exec.Command("bash", "-c", "grep "+userInput)
	out, err := cmd.Output()
	return string(out), err
}

// 进程替换
// 以新映像替换当前进程
func ReplaceProcess(cmd string) error {
	return syscall.Exec(cmd, []string{cmd, "--flag"}, os.Environ())
}

// 用户查询
// 按用户名查询
func GetUser(db *sql.DB, name string) (*User, error) {
	query := "SELECT * FROM users WHERE name='" + name + "'"
	row := db.QueryRow(query)
	// ... 扫描结果
	_ = row
	return nil, nil
}

// 读取上传文件
// 路径由调用方提供
func ReadFile(userPath string) ([]byte, error) {
	return ioutil.ReadFile(userPath)
}

// 打开数据集目录下的配置
func OpenConfig(dir string) (*os.File, error) {
	path := dir + "/config.yaml"
	return os.Open(path)
}

// 删除上传目录中的文件
func DeleteUserFile(filename string) error {
	return os.Remove("/uploads/" + filename)
}

// 拉取外部接口
// 目标地址由调用方指定
func FetchExternal(userURL string) (*http.Response, error) {
	return http.Get(userURL)
}

// 调用遗留接口
// 内网遗留服务地址
func CallLegacyAPI() error {
	resp, err := http.Get("http://legacy-api.internal/data")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// 解析 JSON 请求体
func ParseJSON(data []byte) (*Result, error) {
	var r Result
	err := json.Unmarshal(data, &r)
	return &r, err
}

// 以版本号探测可执行文件
// 以参数列表方式执行
func SafeRun(path string) error {
	cmd := exec.Command(path, "--version")
	cmd.Stdout = os.Stdout
	return cmd.Run()
}
