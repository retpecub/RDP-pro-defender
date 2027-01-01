using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace RdpProDefend.Tray
{
    public static class UiUtil
    {
        public static Color Red => Appearance.Dark ? Color.FromArgb(95,43,52) : Color.FromArgb(255, 220, 220);
        public static Color Orange => Appearance.Dark ? Color.FromArgb(95,61,38) : Color.FromArgb(255, 236, 205);
        public static Color Yellow => Appearance.Dark ? Color.FromArgb(80,72,37) : Color.FromArgb(255, 250, 215);
        public static Color Green => Appearance.Dark ? Color.FromArgb(27,76,62) : Color.FromArgb(222, 245, 222);
        public static Color Gray => Appearance.Dark ? Color.FromArgb(58,66,79) : Color.FromArgb(240, 240, 240);
        public static Color Blue => Appearance.Dark ? Color.FromArgb(35,64,101) : Color.FromArgb(225, 236, 252);

        /// <summary>Иконка-щит нужного цвета (рисуется на лету).</summary>
        public static Icon ShieldIcon(Color color, int size = 32)
        {
            using (var bmp = new Bitmap(size, size))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    float s = size / 64f;
                    var outer = new[] { P(32, 3, s), P(57, 12, s), P(55, 34, s), P(32, 61, s), P(9, 34, s), P(7, 12, s) };
                    using (var b = new SolidBrush(color)) g.FillPolygon(b, outer);
                    using (var pen = new Pen(ControlPaint.Dark(color), Math.Max(1, 2 * s))) g.DrawPolygon(pen, outer);
                    using (var pen = new Pen(Color.White, Math.Max(2, 6 * s)) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                        g.DrawLines(pen, new[] { P(21, 32, s), P(29, 41, s), P(44, 23, s) });
                }
                IntPtr h = bmp.GetHicon();
                return (Icon)Icon.FromHandle(h).Clone();
            }
        }

        private static PointF P(float x, float y, float s) => new PointF(x * s, y * s);

        public static DataGridView MakeGrid()
        {
            var g = new DataGridView
            {
                Dock = DockStyle.Fill,
                ReadOnly = true,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                AllowUserToResizeRows = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = true,
                RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,   // ширина считается один раз в Rebind
                BackgroundColor = SystemColors.Window,
                BorderStyle = BorderStyle.None,
                CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal,
                ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing,
                ColumnHeadersHeight = 26,
            };
            g.DefaultCellStyle.SelectionBackColor = Color.FromArgb(51, 122, 204);
            g.RowTemplate.Height = 22;
            typeof(DataGridView).GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
                ?.SetValue(g, true);
            return g;
        }

        /// <summary>Перепривязать данные, сохранив выделение и прокрутку.</summary>
        public static void Rebind<T>(DataGridView grid, List<T> rows, Func<T, string> key)
        {
            var selected = new HashSet<string>(grid.SelectedRows.Cast<DataGridViewRow>()
                .Where(r => r.DataBoundItem is T).Select(r => key((T)r.DataBoundItem)));
            int scroll = grid.FirstDisplayedScrollingRowIndex;
            bool firstBind = !(grid.DataSource is BindingList<T>);
            grid.DataSource = new BindingList<T>(rows);
            foreach (DataGridViewColumn col in grid.Columns) col.HeaderText = Appearance.T(col.HeaderText);
            if (firstBind || grid.Tag == null)
            {
                // Ширина колонок — один раз (не в режиме авто-подстройки, который пересчитывается на каждой отрисовке)
                grid.AutoResizeColumns(DataGridViewAutoSizeColumnsMode.DisplayedCells);
                foreach (DataGridViewColumn c in grid.Columns) c.Width = Math.Min(Math.Max(c.Width, 60), 520);
                if (rows.Count > 0) grid.Tag = "sized";
            }
            grid.ClearSelection();
            foreach (DataGridViewRow r in grid.Rows)
                if (r.DataBoundItem is T item && selected.Contains(key(item))) r.Selected = true;
            if (scroll >= 0 && scroll < grid.RowCount) { try { grid.FirstDisplayedScrollingRowIndex = scroll; } catch { } }
        }

        /// <summary>Объект строки по индексу — без обращения к grid.Rows[i] (оно «расшаривает» строки и в CellFormatting может зациклить раскладку).</summary>
        public static T ItemAt<T>(DataGridView grid, int rowIndex) where T : class
        {
            var list = grid.DataSource as System.Collections.IList;
            return list != null && rowIndex >= 0 && rowIndex < list.Count ? list[rowIndex] as T : null;
        }

        public static List<T> Selected<T>(DataGridView grid) =>
            grid.SelectedRows.Cast<DataGridViewRow>().Select(r => r.DataBoundItem).OfType<T>().ToList();

        /// <summary>Выполнить в фоне, результат — в UI-потоке.</summary>
        public static void Bg<T>(Control owner, Func<T> work, Action<T> done, Action<Exception> fail = null)
        {
            Task.Run(work).ContinueWith(t =>
            {
                if (owner.IsDisposed || !owner.IsHandleCreated) return;
                try
                {
                    owner.BeginInvoke((Action)(() =>
                    {
                        if (t.IsFaulted)
                        {
                            var ex = t.Exception.GetBaseException();
                            UiLog.Write("Фоновый запрос: " + ex.Message);
                            if (fail != null) fail(ex);
                            else MessageBox.Show(owner, ex.Message, Common.AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        }
                        else
                        {
                            try { done(t.Result); }
                            catch (Exception ex) { UiLog.Error(ex); }
                        }
                    }));
                }
                catch { }
            });
        }

        public static ToolStripButton Btn(string text, EventHandler click)
        {
            var b = new ToolStripButton(text) { DisplayStyle = ToolStripItemDisplayStyle.Text, Margin = new Padding(2, 1, 2, 1) };
            b.Click += click;
            return b;
        }

        /// <summary>Панель инструментов на стандартном ToolStrip (без самодельной авто-раскладки).</summary>
        public static ToolStrip Toolbar(params object[] items)
        {
            var ts = new ToolStrip
            {
                Dock = DockStyle.Top,
                GripStyle = ToolStripGripStyle.Hidden,
                RenderMode = ToolStripRenderMode.System,
                Padding = new Padding(4, 3, 4, 3),
                CanOverflow = true,
                Stretch = true
            };
            foreach (var it in items)
            {
                switch (it)
                {
                    case ToolStripItem tsi: ts.Items.Add(tsi); break;
                    case Label l: ts.Items.Add(new ToolStripLabel(l.Text) { Margin = new Padding(10, 1, 2, 1) }); break;
                    case Control c:
                        c.Margin = Padding.Empty;
                        ts.Items.Add(new ToolStripControlHost(c) { Margin = new Padding(4, 1, 4, 1), AutoSize = false, Width = c.Width, Height = c.Height });
                        break;
                }
            }
            return ts;
        }

        public static bool Confirm(IWin32Window owner, string text) =>
            MessageBox.Show(owner, text, Common.AppInfo.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;

        public static void Info(IWin32Window owner, string text) =>
            MessageBox.Show(owner, text, Common.AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);

        public static string Ago(DateTime utc)
        {
            var d = DateTime.UtcNow - utc;
            if (d.TotalMinutes < 1) return "только что";
            if (d.TotalHours < 1) return $"{(int)d.TotalMinutes} мин назад";
            if (d.TotalDays < 1) return $"{(int)d.TotalHours} ч назад";
            return $"{(int)d.TotalDays} дн назад";
        }

        public static string Left(DateTime? expiresUtc)
        {
            if (expiresUtc == null) return "навсегда";
            var d = expiresUtc.Value - DateTime.UtcNow;
            if (d.TotalSeconds <= 0) return "истекает";
            if (d.TotalHours < 1) return $"{Math.Ceiling(d.TotalMinutes)} мин";
            if (d.TotalDays < 1) return $"{(int)d.TotalHours} ч {d.Minutes} мин";
            return $"{(int)d.TotalDays} дн {d.Hours} ч";
        }
    }

    /// <summary>Простой диалог с несколькими полями.</summary>
    public class PromptForm : Form
    {
        private readonly List<Control> _inputs = new List<Control>();

        public PromptForm(string title, params (string Label, string Default, string[] Options)[] fields)
        {
            Text = Appearance.T(title);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MaximizeBox = MinimizeBox = false;
            ShowInTaskbar = false;
            AutoScaleMode = AutoScaleMode.Dpi;
            Font = SystemFonts.MessageBoxFont;
            var table = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(10), AutoSize = true };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 300));
            foreach (var f in fields)
            {
                table.Controls.Add(new Label { Text = Appearance.T(f.Label), AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 8, 3) });
                Control input;
                if (f.Options != null)
                {
                    var cb = new ComboBox { Width = 290, DropDownStyle = ComboBoxStyle.DropDown };
                    cb.Items.AddRange(f.Options);
                    cb.Text = f.Default ?? "";
                    input = cb;
                }
                else input = new TextBox { Width = 290, Text = f.Default ?? "" };
                _inputs.Add(input);
                table.Controls.Add(input);
            }
            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Width = 90 };
            var cancel = new Button { Text = "Отмена", DialogResult = DialogResult.Cancel, Width = 90 };
            var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill, AutoSize = true };
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            table.Controls.Add(new Label());
            table.Controls.Add(buttons);
            Controls.Add(table);
            AcceptButton = ok;
            CancelButton = cancel;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
        }

        public string this[int i] => _inputs[i].Text.Trim();
    }
}
