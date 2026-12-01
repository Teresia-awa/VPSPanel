using System.ComponentModel;
using System.Windows;
using VPSPanel.Core;

namespace VPSPanel.Desktop;

internal sealed class BatchImportViewModel : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    private string input="";
    public IReadOnlyList<ImportRow> Rows { get; private set; }=[];
    public string Summary { get; private set; }="链接仅在本机解析。有提醒的项目可手动勾选。";
    public string Input
    {
        get=>input;
        set {
            input=value;
            try {
                Rows=ShareLink.Preview(value);
                Summary=$"可导入 {Rows.Count(r=>r.Status==ImportStatus.Ready)} 项，有提醒 {Rows.Count(r=>r.Status==ImportStatus.Warning)} 项，跳过 {Rows.Count(r=>!r.Selectable)} 项。";
            } catch(PanelException ex) {Rows=[];Summary=ex.Message;}
            PropertyChanged?.Invoke(this,new(null));
        }
    }
    public ExitProfile[] Selected()=>Rows.Where(r=>r.Selectable && r.Selected).Select(r=>r.Profile!).ToArray();
}
public partial class BatchImportDialog : Window
{
    private readonly BatchImportViewModel model=new();
    internal BatchImportDialog(bool paste){InitializeComponent();DataContext=model;if(paste)ReadClipboard();}
    internal ExitProfile[] Selected=>model.Selected();
    private void ReadClipboard(){try{model.Input=Clipboard.GetText();}catch(System.Runtime.InteropServices.COMException){MessageBox.Show(this,"剪贴板正忙，请重试。");}}
    private void Paste(object sender,RoutedEventArgs e)=>ReadClipboard();
    private void Confirm(object sender,RoutedEventArgs e){if(Selected.Length>0)DialogResult=true;else MessageBox.Show(this,"请勾选要导入的有效节点。");}
}
