package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

const projectURL = "https://github.com/xxddccaa/sbpanel"

const usage = `sbpanel —— 在没有桌面的 Linux 上用网页管理 sing-box 订阅

不带参数运行会打开管理菜单。也可以直接用子命令：

  安装和维护
    sbpanel install      安装或修复服务，打开面板地址即可使用
    sbpanel update       更新 sbpanel 到最新版本
    sbpanel uninstall    卸载（加 --purge 同时删除订阅和设置）

  日常管理
    sbpanel status       查看运行状态、面板地址、代理是否可用
    sbpanel url          打印网页面板地址
    sbpanel open         在浏览器打开网页面板（无桌面环境则打印地址）
    sbpanel env          输出终端代理环境变量（eval "$(sbpanel env)"，--unset 取消）
    sbpanel switch       终端查看或切换节点（--list / --auto / --fastest / 关键词）
    sbpanel start | stop | restart
    sbpanel enable | disable     开机自启
    sbpanel logs [-f]    查看日志（-f 持续输出）
    sbpanel listen ADDR  修改面板监听地址，例如 0.0.0.0:8091 或 127.0.0.1:8091

  其他
    sbpanel serve        前台运行面板（服务用的就是它）
    sbpanel version

项目主页: ` + projectURL + `
`

func main() {
	log.SetFlags(log.LstdFlags)
	args := os.Args[1:]
	if len(args) == 0 {
		if stdinIsTerminal() {
			exitOn(runMenu())
			return
		}
		fmt.Print(usage)
		return
	}
	commands := map[string]func([]string) error{
		"serve":     runServe,
		"install":   runInstall,
		"update":    runUpdate,
		"uninstall": runUninstall,
		"status":    runStatus,
		"url":       runURL,
		"open":      runOpen,
		"env":       runEnv,
		"switch":    runSwitch,
		"start":     serviceAction("start"),
		"stop":      serviceAction("stop"),
		"restart":   serviceAction("restart"),
		"enable":    serviceAction("enable"),
		"disable":   serviceAction("disable"),
		"logs":      runLogs,
		"listen":    runListen,
		"menu":      func([]string) error { return runMenu() },
	}
	switch args[0] {
	case "version", "-v", "--version":
		fmt.Println("sbpanel", version)
		return
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	}
	command, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "不认识的命令: %s\n\n%s", args[0], usage)
		os.Exit(2)
	}
	exitOn(command(args[1:]))
}

func exitOn(err error) {
	if errors.Is(err, errPanelRestart) {
		os.Exit(panelRestartExitCode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, colorRed("错误: ")+err.Error())
		os.Exit(1)
	}
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func stdinIsTerminal() bool { return isTerminal(os.Stdin) }

func stdoutIsTerminal() bool { return isTerminal(os.Stdout) }

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func defaultDataDir() string {
	if dir := os.Getenv("STATE_DIRECTORY"); dir != "" { // set by systemd StateDirectory=
		return dir
	}
	return currentLayout().DataDir
}

type serveOptions struct {
	dataDir      string
	listen       string
	singBox      string
	allowedHosts []string
	allowedCIDRs []netip.Prefix
}

func parseServeOptions(args []string, errorHandling flag.ErrorHandling) (serveOptions, error) {
	// Defaults come from the environment so the systemd unit can stay fixed and the
	// settings live in /etc/sbpanel/sbpanel.env.
	flags := flag.NewFlagSet("serve", errorHandling)
	dataDir := flags.String("data", envOr("SBPANEL_DATA", defaultDataDir()), "数据目录（环境变量 SBPANEL_DATA）")
	listen := flags.String("listen", envOr("SBPANEL_LISTEN", defaultPanelListen), "网页面板监听地址（环境变量 SBPANEL_LISTEN）")
	singBox := flags.String("sing-box", envOr("SBPANEL_SING_BOX", "sing-box"), "sing-box 可执行文件（环境变量 SBPANEL_SING_BOX）")
	allowedHosts := flags.String("allowed-hosts", envOr("SBPANEL_ALLOWED_HOSTS", ""),
		"除了 IP 和 localhost，还允许用哪些域名访问面板，逗号分隔（环境变量 SBPANEL_ALLOWED_HOSTS）")
	allowedCIDRsRaw := flags.String("allowed-cidrs", envOr(allowedCIDRsEnv, ""),
		"允许访问面板的客户端 IP 或 CIDR 网段，逗号分隔，留空允许全部（环境变量 SBPANEL_ALLOWED_CIDRS）")
	if err := flags.Parse(args); err != nil {
		return serveOptions{}, err
	}
	allowedCIDRs, err := resolveAllowedCIDRs(*allowedCIDRsRaw)
	if err != nil {
		return serveOptions{}, fmt.Errorf("无效的 --allowed-cidrs 配置: %w", err)
	}
	return serveOptions{
		dataDir:      *dataDir,
		listen:       *listen,
		singBox:      *singBox,
		allowedHosts: parseAllowedHosts(*allowedHosts),
		allowedCIDRs: allowedCIDRs,
	}, nil
}

// resolveAllowedCIDRs returns a non-nil empty slice when blank so an explicit
// --allowed-cidrs "" overrides SBPANEL_ALLOWED_CIDRS instead of falling back to it.
func resolveAllowedCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return []netip.Prefix{}, nil
	}
	return parseAllowedCIDRs(raw)
}

func runServe(args []string) error {
	opts, err := parseServeOptions(args, flag.ExitOnError)
	if err != nil {
		return err
	}
	if os.Getenv(panelWorkerEnv) != "1" {
		return supervisePanel(opts.dataDir, args)
	}
	ready := takePanelReadySignal()

	// The system sing-box is optional once a kernel has been installed from the panel.
	systemBinary, _ := exec.LookPath(opts.singBox)
	if err := os.MkdirAll(opts.dataDir, 0o700); err != nil {
		return err
	}
	unlock, err := lockDataDir(opts.dataDir)
	if err != nil {
		return err
	}
	defer unlock()
	// Holding the lock means no other panel uses this directory, so a sing-box still
	// running its config was orphaned (the panel was killed) and would hold the ports.
	if killed := killStaleCores(opts.dataDir); killed > 0 {
		log.Printf("结束了 %d 个上次遗留的 sing-box 进程", killed)
	}
	kernel := NewKernel(systemBinary, filepath.Join(opts.dataDir, "kernel"))
	if kernel.Active() == "" {
		log.Printf("还没有安装 sing-box：可以在网页面板“设置 → sing-box 内核”里一键安装")
	}
	runDir := filepath.Join(opts.dataDir, "run")
	tempDir := filepath.Join(runDir, "tmp")
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return err
	}

	store, err := OpenStore(filepath.Join(opts.dataDir, "state.json"))
	if err != nil {
		return err
	}
	if err := store.Update(func(state *State) error {
		if state.ClashSecret == "" {
			state.ClashSecret = randomPassword(24)
		}
		if state.ClashPort == 0 || !portFree(state.ClashPort) {
			port, err := freeLoopbackPort(state.Settings.ListenPort)
			if err != nil {
				return err
			}
			state.ClashPort = port
		}
		return nil
	}); err != nil {
		return err
	}
	state := store.Snapshot()

	if active := kernel.Active(); active != "" {
		log.Printf("sbpanel %s，使用 %s (sing-box %s)", version, active, kernel.Version(active))
	} else {
		log.Printf("sbpanel %s", version)
	}

	configPath := filepath.Join(opts.dataDir, "config.json")
	core := NewCore(kernel.Active, configPath, runDir, clashAddress(state.ClashPort), state.ClashSecret)
	app := NewApp(store, core, &singBoxChecker{binary: kernel.Active, tempDir: tempDir}, kernel, AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(opts.dataDir, "rules"),
		Temp:    tempDir,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	kernel.SetContext(ctx)
	restart := make(chan struct{}, 1)
	app.panel = newPanelUpdater(ctx, filepath.Join(opts.dataDir, "panel"), ready.supervised(), func() {
		select {
		case restart <- struct{}{}:
		default:
		}
	})

	listener, err := net.Listen("tcp", opts.listen)
	if err != nil {
		return fmt.Errorf("网页面板无法监听 %s: %w", opts.listen, err)
	}
	server := &http.Server{
		Handler: (&Server{
			app:          app,
			allowedHosts: opts.allowedHosts,
			allowedCIDRs: opts.allowedCIDRs,
		}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("网页面板: http://%s", opts.listen)
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("网页面板退出: %v", err)
			stop()
		}
	}()

	app.Startup(ctx)
	go app.RunScheduler(ctx)
	if err := ready.send(); err != nil {
		log.Printf("通知 sbpanel 主进程失败: %v", err)
		stop()
	}

	restarting := false
	select {
	case <-ctx.Done():
	case <-restart:
		restarting = true
		stop()
	}
	log.Printf("正在退出")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
	if err := kernel.Shutdown(shutdownCtx); err != nil {
		log.Printf("等待内核升级任务退出超时: %v", err)
	}
	// Stop the process and cancel crash-restart backoff while keeping CoreEnabled,
	// so wait()/restartAfterCrash cannot spawn an orphan sing-box during exit or self-update.
	if err := core.Stop(); err != nil {
		return err
	}
	if restarting {
		return errPanelRestart
	}
	return nil
}

func portFree(port int) bool {
	listener, err := net.Listen("tcp", clashAddress(port))
	if err != nil {
		return false
	}
	listener.Close()
	return true
}

func freeLoopbackPort(avoid int) (int, error) {
	for range 20 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		if port != avoid {
			return port, nil
		}
	}
	return 0, errors.New("找不到空闲端口")
}

// lockDataDir stops a second sbpanel (say, a manual `sbpanel serve` while the service
// runs) from managing the same data directory and fighting over sing-box.
func lockDataDir(dir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("数据目录 %s 已经被另一个 sbpanel 使用（服务已经在运行？用 sbpanel status 查看）", dir)
	}
	return func() { file.Close() }, nil
}
