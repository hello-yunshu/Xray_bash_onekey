// Isolated probe of source fragments in 05293fdf, NOT full idleleo build.
package main
import("bufio";"context";"fmt";"os";"os/signal";"strings";"syscall")
// exact isTTY body from cmd/idleleo/main.go
func isTTY(f *os.File) bool { fi,err:=f.Stat();if err!=nil{return false};return fi.Mode()&os.ModeCharDevice!=0 }
func main(){
 if len(os.Args)>1 && os.Args[1]=="signal" {ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop();scanner:=bufio.NewScanner(os.Stdin);fmt.Println("ready");if ctx.Err()!=nil{return};scanner.Scan();fmt.Println("scan returned",ctx.Err());return}
 f,_:=os.OpenFile("/dev/null",os.O_RDWR,0);defer f.Close();fmt.Printf("isTTY(/dev/null)=%t\n",isTTY(f))
 // Exact whitespace primitive in menu.go writeWrapped, isolated to show layout loss.
 s:="  1  Nodes and sharing       Config, connection details";fmt.Printf("original=%q\nfields/join=%q\n",s,strings.Join(strings.Fields(s)," "))
 // Optional-UUID branch and menuRead semantics from menuUserChange; no dispatch.
 scanner:=bufio.NewScanner(strings.NewReader("test-user\n0\n\n1\n"));read:=func()(string,bool){if !scanner.Scan(){return "",false};v:=strings.TrimSpace(scanner.Text());if v=="0"{fmt.Println("cancelled message");return "",false};return v,true};ident,ok:=read();if !ok{return};args:=[]string{"--email",ident};if uuid,ok:=read();ok&&uuid!=""{args=append(args,"--uuid",uuid)};validator,_:=read();if validator==""{validator="default-validator"};confirm,_:=read();fmt.Printf("after UUID 0: args=%v validator=%s nextConfirm=%q; would reach dispatch=%t\n",args,validator,confirm,confirm=="1")
}
