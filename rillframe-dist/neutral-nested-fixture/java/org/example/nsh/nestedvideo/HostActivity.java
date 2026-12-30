package org.example.nsh.nestedvideo;
import android.app.Activity;
import android.os.Bundle;
import android.widget.*;
public final class HostActivity extends Activity {
  FrameLayout root;
  com.longbridge.nsh.NshView parent;
  public void onCreate(Bundle state) {
    super.onCreate(state); root=new FrameLayout(this); setContentView(root);
  }
  protected void onDestroy(){
    if(parent!=null){parent.destroy();parent=null;}
    super.onDestroy();
  }
}
