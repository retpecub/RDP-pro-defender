using System;
using System.ComponentModel;
using System.Linq;
using RdpProDefend.Common;

namespace RdpProDefend.Tray
{
    internal sealed class EnglishSettings : CustomTypeDescriptor
    {
        internal readonly Settings Value;
        internal EnglishSettings(Settings value) { Value = value; }
        public override object GetPropertyOwner(PropertyDescriptor pd) => Value;
        public override PropertyDescriptorCollection GetProperties() => GetProperties(null);
        public override PropertyDescriptorCollection GetProperties(Attribute[] attributes)
        {
            var props=TypeDescriptor.GetProperties(Value,attributes).Cast<PropertyDescriptor>().Where(x=>x.IsBrowsable);
            return new PropertyDescriptorCollection(props.Select(x=>
            {
                string name=System.Text.RegularExpressions.Regex.Replace(x.Name,"([a-z])([A-Z])","$1 $2");
                string[] groups={"General","Traps","Strict blocks","Soft blocks","Escalation","Subnets","Notifications"};
                string group=groups.First();
                if (int.TryParse(x.Category.Substring(0,1),out int i) && i>=1 && i<=groups.Length) group=i+". "+groups[i-1];
                string description="";
                if (x.Name.EndsWith("Durations")) description="Minutes by level, separated by commas. Zero means permanent.";
                if (x.Name=="TrapUsernames") description="A single failure for one of these names triggers strict blocking. Exclude your own accounts.";
                if (x.Name=="ProtectionEnabled") description="False disables new automatic blocks. Existing and manual rules stay in force.";
                if (x.Name=="SubnetBanEnabled") description="May block an entire subnet. Check trusted addresses before enabling.";
                return TypeDescriptor.CreateProperty(typeof(Settings),x,new DisplayNameAttribute(name),
                    new CategoryAttribute(group),new DescriptionAttribute(description));
            }).ToArray());
        }
    }
}
